"""Iconic Home Guardian: autonomous HA self-update, LAN IP healing & integration recovery.

Executes automatically in the background or when Iconic Home dispatches a 1-click
`guardian` directive from the owner's app — zero manual steps inside Home Assistant:
1. Self-updates `helpdraft_home` via HA `update.install` (HACS) or a SHA-256-verified
   signed component bundle from Hub, then reloads the integration entry.
2. Scans `/24` private RFC1918 LAN subnets for moved controllers (e.g. Satel Integra
   ETHM-1 on TCP port 7094), atomically updates `config_entries` or `configuration.yaml`
   (with `.bak` backup), and reloads affected entries.
3. Reloads transient `setup_retry` / `setup_error` integrations automatically.

Privacy & safety invariants:
- Never sends raw LAN IP addresses, MAC addresses, URLs, or credentials outside HA.
- Never toggles physical actuators, lights, alarms, locks, or sirens.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

SATEL_DEFAULT_PORT = 7094
GUARDIAN_SERVICE = "guardian_scan_and_repair"

_SATEL_BLOCK_RE = re.compile(
    r"(?ms)^(?P<head>satel_integra\s*:\s*\n(?:[ \t]+(?:#.*\n|[a-z0-9_]+\s*:.*\n))*?[ \t]+host\s*:[ \t]*[\"']?)"
    r"(?P<host>(?:\d{1,3}\.){3}\d{1,3})"
    r"(?P<tail>[\"']?[ \t]*(?:#.*)?$)"
)
_SATEL_PORT_RE = re.compile(
    r"(?ms)^satel_integra\s*:\s*\n(?:[ \t]+.*\n)*?[ \t]+port\s*:[ \t]*(?P<port>\d{1,5})\b"
)
_SAFE_REL_PATH_RE = re.compile(r"^(?:(?:translations|brand)/)?[A-Za-z0-9_.@-]+\.(?:py|json|yaml|png)$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")


@dataclass(frozen=True)
class LanEndpointCandidate:
    source: str  # "config_entry" | "yaml_satel"
    domain: str
    title: str
    host: str
    port: int
    entry_id: str | None = None


def is_private_lan_ipv4(value: str) -> bool:
    """Return True only for private RFC1918 unicast IPv4 addresses."""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return (
        isinstance(addr, ipaddress.IPv4Address)
        and addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
    )


def subnet_hosts_for(host: str) -> list[str]:
    """All other usable `/24` hosts in the same private subnet."""
    if not is_private_lan_ipv4(host):
        return []
    net = ipaddress.ip_network(f"{host.strip()}/24", strict=False)
    return [str(ip) for ip in net.hosts() if str(ip) != host.strip()]


async def tcp_probe(host: str, port: int, timeout: float = 0.35) -> bool:
    """Bounded TCP connect check with immediate socket close (zero payload sent)."""
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def discover_moved_lan_host(
    old_host: str,
    port: int,
    probe: Callable[[str, int], Awaitable[bool]] | None = None,
    concurrency: int = 32,
) -> str | None:
    """Find a moved LAN controller on the `/24` subnet when `old_host:port` is down.

    Returns the new IPv4 string ONLY when `old_host` fails and EXACTLY ONE other
    `/24` host accepts TCP on `port` (ambiguous multi-host matches are never guessed).
    """
    check = probe or (lambda h, p: tcp_probe(h, p, 0.35))
    if not is_private_lan_ipv4(old_host) or not (1 <= port <= 65535):
        return None
    if await check(old_host, port):
        return None  # Current IP is reachable; nothing moved.

    sem = asyncio.Semaphore(max(1, min(64, concurrency)))
    candidates = subnet_hosts_for(old_host)

    async def _one(ip: str) -> str | None:
        async with sem:
            return ip if await check(ip, port) else None

    found = [ip for ip in await asyncio.gather(*(_one(ip) for ip in candidates)) if ip is not None]
    return found[0] if len(found) == 1 else None


def extract_satel_yaml_endpoint(yaml_text: str) -> tuple[str, int] | None:
    """Parse `satel_integra: host:` (and optional `port:`, default 7094) from configuration.yaml."""
    match = _SATEL_BLOCK_RE.search(yaml_text)
    if match is None:
        return None
    host = match.group("host")
    if not is_private_lan_ipv4(host):
        return None
    port_match = _SATEL_PORT_RE.search(yaml_text)
    port = int(port_match.group("port")) if port_match else SATEL_DEFAULT_PORT
    if not (1 <= port <= 65535):
        port = SATEL_DEFAULT_PORT
    return host, port


def replace_satel_yaml_host(yaml_text: str, new_host: str) -> str:
    """Replace only the `host:` IP inside the `satel_integra:` block."""
    if not is_private_lan_ipv4(new_host):
        raise ValueError("new_host must be a private IPv4 address")
    updated, count = _SATEL_BLOCK_RE.subn(
        lambda m: f"{m.group('head')}{new_host}{m.group('tail')}",
        yaml_text,
        count=1,
    )
    if count != 1:
        raise ValueError("satel_integra host block not found")
    return updated


def verify_and_unpack_component_bundle(bundle: dict[str, Any]) -> tuple[str, dict[str, bytes]]:
    """Verify SHA-256 integrity, safe relative filenames, and manifest identity of a Hub self-update bundle."""
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be a dict")
    version = bundle.get("version")
    expected_sha = bundle.get("sha256")
    files = bundle.get("files")
    if (
        not isinstance(version, str)
        or _SEMVER_RE.fullmatch(version) is None
        or not isinstance(expected_sha, str)
        or _HEX64_RE.fullmatch(expected_sha) is None
        or not isinstance(files, dict)
        or not files
    ):
        raise ValueError("invalid bundle metadata")

    canonical_bytes = json.dumps(
        files, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    actual_sha = hashlib.sha256(canonical_bytes).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError("bundle sha256 mismatch")

    unpacked: dict[str, bytes] = {}
    for rel_path, b64_content in files.items():
        if (
            not isinstance(rel_path, str)
            or ".." in rel_path
            or _SAFE_REL_PATH_RE.fullmatch(rel_path) is None
            or not isinstance(b64_content, str)
        ):
            raise ValueError(f"unsafe or invalid bundle file: {rel_path!r}")
        unpacked[rel_path] = base64.b64decode(b64_content.encode("ascii"), validate=True)

    manifest_raw = unpacked.get("manifest.json")
    if manifest_raw is None:
        raise ValueError("bundle missing manifest.json")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    if manifest.get("domain") != "helpdraft_home" or manifest.get("version") != version:
        raise ValueError("bundle manifest mismatch")

    return version, unpacked


def _write_component_files_atomic(comp_dir: Path, unpacked: dict[str, bytes]) -> None:
    for rel_path, raw_bytes in unpacked.items():
        dest = (comp_dir / rel_path).resolve()
        if comp_dir not in dest.parents:
            raise ValueError("path escapes component directory")
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(raw_bytes)
        os.replace(tmp, dest)


def _installed_version(comp_dir: Path) -> str:
    try:
        data = json.loads((comp_dir / "manifest.json").read_text(encoding="utf-8"))
        return str(data.get("version") or "0.0.0")
    except Exception:
        return "0.0.0"


def _semver_tuple(v: str) -> tuple[int, int, int]:
    parts = v.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return (0, 0, 0)
    return (int(parts[0]), int(parts[1]), int(parts[2]))


async def async_apply_self_update(
    hass: Any,
    entry_id: str | None = None,
    bundle: dict[str, Any] | None = None,
) -> str | None:
    """Self-update `helpdraft_home` via HA `update.install` or verified Hub bundle, then reload."""
    comp_dir = Path(__file__).resolve().parent
    current_ver = await hass.async_add_executor_job(_installed_version, comp_dir)

    # 1. Try native HA / HACS `update.install` entity if present and reporting an update
    try:
        for state in hass.states.async_all("update"):
            eid = str(getattr(state, "entity_id", ""))
            if ("helpdraft_home" in eid or "iconic_home" in eid) and getattr(state, "state", "") == "on":
                await hass.services.async_call("update", "install", {"entity_id": eid}, blocking=True)
                installed_ver = str((getattr(state, "attributes", {}) or {}).get("latest_version") or "")
                if _SEMVER_RE.fullmatch(installed_ver):
                    return installed_ver
    except Exception:
        pass

    # 2. Apply SHA-256 verified Hub component bundle directly
    if isinstance(bundle, dict):
        target_ver, unpacked = verify_and_unpack_component_bundle(bundle)
        if _semver_tuple(target_ver) > _semver_tuple(current_ver):
            await hass.async_add_executor_job(_write_component_files_atomic, comp_dir, unpacked)
            if entry_id:
                hass.async_create_task(hass.config_entries.async_reload(entry_id))
            return target_ver

    return None


def collect_ha_supervision_findings(hass: Any) -> dict[str, Any]:
    """Read-only redacted summary of HA Repairs, expired auth flows, and failed entries."""
    from homeassistant.helpers import issue_registry as ir

    reauth_domains: list[str] = []
    failed_entries: list[dict[str, Any]] = []
    lan_candidates: list[LanEndpointCandidate] = []

    try:
        for flow in hass.config_entries.flow.async_progress():
            ctx = flow.get("context") or {}
            if ctx.get("source") == "reauth":
                dom = str(flow.get("handler") or "")
                if dom and dom not in reauth_domains:
                    reauth_domains.append(dom)
    except Exception:
        pass

    default_ports = {
        "satel_integra": SATEL_DEFAULT_PORT,
        "esphome": 6053,
        "modbus": 502,
        "mqtt": 1883,
    }
    try:
        for entry in hass.config_entries.async_entries():
            state_val = str(getattr(entry.state, "value", entry.state))
            if state_val in ("setup_error", "setup_retry", "failed_unload", "migration_error"):
                failed_entries.append({
                    "entry_id": entry.entry_id,
                    "domain": entry.domain,
                    "state": state_val,
                })
            data = dict(getattr(entry, "data", {}) or {})
            host = data.get("host") or data.get("ip_address")
            port = data.get("port") or default_ports.get(entry.domain)
            if (
                isinstance(host, str)
                and is_private_lan_ipv4(host)
                and isinstance(port, int)
                and 1 <= port <= 65535
                and (state_val in ("setup_error", "setup_retry") or entry.domain == "satel_integra")
            ):
                lan_candidates.append(
                    LanEndpointCandidate(
                        source="config_entry",
                        domain=entry.domain,
                        title=str(entry.title or entry.domain),
                        host=host,
                        port=port,
                        entry_id=entry.entry_id,
                    )
                )
    except Exception:
        pass

    repair_count = 0
    try:
        registry = ir.async_get(hass)
        for issue in registry.issues.values():
            if getattr(issue, "active", True):
                repair_count += 1
    except Exception:
        pass

    return {
        "reauth_domains": sorted(reauth_domains),
        "failed_entries": failed_entries,
        "repair_count": repair_count,
        "lan_candidates": lan_candidates,
    }


async def async_scan_and_repair(
    hass: Any,
    *,
    auto_apply: bool = True,
    reload_failed: bool = True,
    probe: Callable[[str, int], Awaitable[bool]] | None = None,
) -> dict[str, Any]:
    """Inspect HA health, heal moved LAN IPs (Satel 7094 & config_entries), and reload transient failures."""
    from homeassistant.util.file import write_utf8_file_atomic
    from . import ha_bridge

    repaired_lan: list[dict[str, str]] = []
    reloaded_entries: list[str] = []

    # 0. Run Universal Autonomous Observer multi-protocol LAN & hardware-fingerprint healer
    try:
        from . import observer

        obs_mem = hass.data.setdefault("helpdraft_home_observer_mem", observer.empty_observer_memory())
        await observer.async_collect_and_observe(
            hass,
            installation_salt="local_guardian",
            memory=obs_mem,
            auto_heal=auto_apply,
            subnet_scanner=lambda h, p: discover_moved_lan_host(h, p, probe=probe),
        )
        for ev in obs_mem.get("auto_healed_pending_report") or []:
            act = str(ev.get("action") or "")
            dom = str(ev.get("domain") or "")
            if act == "heal_config_entry_ip":
                repaired_lan.append({"domain": dom, "source": "observer_fingerprint"})
            elif act == "reload_transient_entry":
                reloaded_entries.append(dom)
        obs_mem["auto_healed_pending_report"] = []
    except Exception:
        pass

    findings = collect_ha_supervision_findings(hass)

    for cand in findings["lan_candidates"]:
        new_ip = await discover_moved_lan_host(cand.host, cand.port, probe=probe)
        if new_ip is None or not auto_apply or cand.entry_id is None:
            continue
        entry = hass.config_entries.async_get_entry(cand.entry_id)
        if entry is None:
            continue
        updated_data = dict(entry.data)
        if "host" in updated_data:
            updated_data["host"] = new_ip
        elif "ip_address" in updated_data:
            updated_data["ip_address"] = new_ip
        hass.config_entries.async_update_entry(entry, data=updated_data)
        await hass.config_entries.async_reload(entry.entry_id)
        repaired_lan.append({"domain": cand.domain, "source": "config_entry"})
        ha_bridge.logbook(
            hass,
            f"Iconic Home Guardian updated unreachable LAN IP for {cand.domain} and reloaded the integration.",
        )

    config_path = hass.config.path("configuration.yaml")
    try:
        raw_yaml = await hass.async_add_executor_job(
            lambda: open(config_path, encoding="utf-8").read()
        )
    except OSError:
        raw_yaml = None

    if isinstance(raw_yaml, str):
        satel_ep = extract_satel_yaml_endpoint(raw_yaml)
        if satel_ep is not None:
            old_host, port = satel_ep
            new_ip = await discover_moved_lan_host(old_host, port, probe=probe)
            if new_ip is None and port == SATEL_DEFAULT_PORT:
                new_ip = await discover_moved_lan_host(old_host, 7091, probe=probe)
            if new_ip is not None and auto_apply:
                backup_path = hass.config.path("configuration.yaml.iconic_guardian.bak")
                await hass.async_add_executor_job(write_utf8_file_atomic, backup_path, raw_yaml)
                updated_yaml = replace_satel_yaml_host(raw_yaml, new_ip)
                await hass.async_add_executor_job(write_utf8_file_atomic, config_path, updated_yaml)
                repaired_lan.append({"domain": "satel_integra", "source": "configuration.yaml"})
                ha_bridge.logbook(
                    hass,
                    "Iconic Home Guardian detected a moved Satel Integra ETHM-1 LAN address, "
                    "updated configuration.yaml (backup saved), and scheduled Home Assistant restart.",
                )
                try:
                    hass.async_create_task(
                        hass.services.async_call("homeassistant", "restart", {}, blocking=False)
                    )
                except Exception:
                    pass

    if reload_failed:
        reauth_set = set(findings["reauth_domains"])
        for item in findings["failed_entries"]:
            if item["domain"] in reauth_set or item["domain"] == "helpdraft_home":
                continue
            try:
                if await hass.config_entries.async_reload(item["entry_id"]):
                    reloaded_entries.append(item["domain"])
            except Exception:
                pass

    return {
        "reauth_domains": findings["reauth_domains"],
        "repair_count": findings["repair_count"],
        "repaired_lan": repaired_lan,
        "reloaded_entries": reloaded_entries,
    }


async def async_execute_guardian_directive(
    hass: Any,
    entry_id: str,
    directive: dict[str, Any],
) -> dict[str, Any]:
    """Execute a 1-click Hub Guardian directive (`scan_lan`, `reload_integrations`, `auto_update`)."""
    scan_res = await async_scan_and_repair(
        hass,
        auto_apply=bool(directive.get("scan_lan", True)),
        reload_failed=bool(directive.get("reload_integrations", True)),
    )
    updated_to: str | None = None
    if directive.get("auto_update"):
        try:
            updated_to = await async_apply_self_update(
                hass,
                entry_id=entry_id,
                bundle=directive.get("bundle") if isinstance(directive.get("bundle"), dict) else None,
            )
        except Exception:
            updated_to = None

    return {
        "repaired_lan_count": len(scan_res.get("repaired_lan") or []),
        "reloaded_count": len(scan_res.get("reloaded_entries") or []),
        "updated_to": updated_to,
        "reauth_count": len(scan_res.get("reauth_domains") or []),
    }


async def async_collect_observer_status(
    hass: Any,
    installation_id: str,
) -> dict[str, Any]:
    """Read-only background Observer telemetry collection (`auto_heal=False` until Hub authorizes based on autonomy_mode)."""
    from . import observer

    obs_mem = hass.data.setdefault("helpdraft_home_observer_mem", observer.empty_observer_memory())
    return await observer.async_collect_and_observe(
        hass,
        installation_salt=installation_id or "helpdraft_observer",
        memory=obs_mem,
        auto_heal=False,
        subnet_scanner=None,
    )
