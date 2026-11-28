"""Iconic Autonomous Observer (Edge Engine v0.7.0): multi-protocol LAN discovery,
hardware fingerprint memory, root-cause telemetry, and verify-or-rollback healing.

Supported market ecosystems out of the box:
- Alarm & Wired Bus: Satel Integra (`ETHM-1` / `Plus` 7094/7091), Modbus TCP (502), KNX/IP (3671)
- Wi-Fi Cloud + LAN: Sonoff / eWeLink (`ewelink`, `sonoff`), Tuya (`tuya`, `localtuya`, `tuya_local`),
  Xiaomi Miio / Yeelight / Roborock, TP-Link Tapo / Kasa (`tplink`)
- Local-First Wi-Fi: Shelly, BleBox, WLED, ESPHome (6053)
- IR/RF & Bridges: Broadlink (`RM4` / `SP4` UDP discovery + `is_locked` detection), Philips Hue, SLZB-06 (6638)
- Multiroom Audio & Media: Sonos (UPnP `1400` `RINCON`), Google Cast (`8009`), Apple TV / AirPlay
- Mesh Coordinators & Brokers: MQTT / Mosquitto (`1883`), Zigbee2MQTT, ZHA, Z-Wave JS (`3000`), Matter (`5580`)

Privacy & safety invariants:
- Never transmits raw LAN IPv4/IPv6 addresses, raw MAC addresses, credentials, or presence states outside HA.
- Never toggles physical actuators (lights, switches, locks, covers, alarms, sirens).
- Every config_entry host update stores a pre-change snapshot and automatically rolls back if reload fails.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

OBSERVER_SCHEMA = "ha-observer/1"
OBSERVER_STORE_SUFFIX = ".observer_v1"
CIRCUIT_WINDOW_SECONDS = 21600  # 6 hours
CIRCUIT_COOLDOWN_SECONDS = 900  # 15 min minimum between retries on same target
CIRCUIT_MAX_ATTEMPTS = 2

_MAC_HEX_RE = re.compile(r"^[0-9a-f]{12}$")
_RAW_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RAW_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_RINCON_RE = re.compile(r"\b(RINCON_[A-Z0-9]{12,24})\b")
_TUYA_JSON_RE = re.compile(rb"\{\s*\"ip\"\s*:\s*\"[^\"]+\".*?\"gwId\"\s*:\s*\"[^\"]+\".*?\}", re.DOTALL)


@dataclass(frozen=True)
class ProtocolProfile:
    domain: str
    family: str
    tcp_ports: tuple[int, ...] = ()
    udp_ports: tuple[int, ...] = ()
    http_identity_path: str | None = None
    unique_subnet_safe: bool = False  # True only for dedicated controller ports unlikely to collide


PROTOCOL_PROFILES: dict[str, ProtocolProfile] = {
    "satel_integra": ProtocolProfile("satel_integra", "alarm_panel", tcp_ports=(7094, 7091), unique_subnet_safe=True),
    "ewelink": ProtocolProfile("ewelink", "wifi_cloud_lan", tcp_ports=(8081,)),
    "sonoff": ProtocolProfile("sonoff", "wifi_cloud_lan", tcp_ports=(8081, 80)),
    "tuya": ProtocolProfile("tuya", "wifi_cloud_lan", tcp_ports=(6668,), udp_ports=(6666, 6667)),
    "localtuya": ProtocolProfile("localtuya", "wifi_cloud_lan", tcp_ports=(6668,), udp_ports=(6666, 6667)),
    "tuya_local": ProtocolProfile("tuya_local", "wifi_cloud_lan", tcp_ports=(6668,), udp_ports=(6666, 6667)),
    "broadlink": ProtocolProfile("broadlink", "ir_rf_bridge", udp_ports=(80,)),
    "sonos": ProtocolProfile("sonos", "multiroom_audio", tcp_ports=(1400,), http_identity_path="/xml/device_description.xml"),
    "shelly": ProtocolProfile("shelly", "local_wifi", tcp_ports=(80,), http_identity_path="/shelly"),
    "blebox": ProtocolProfile("blebox", "local_wifi", tcp_ports=(80,), http_identity_path="/api/device/state"),
    "wled": ProtocolProfile("wled", "local_wifi", tcp_ports=(80,), http_identity_path="/json/info"),
    "esphome": ProtocolProfile("esphome", "local_wifi", tcp_ports=(6053,), unique_subnet_safe=False),
    "hue": ProtocolProfile("hue", "zigbee_bridge", tcp_ports=(80, 443), http_identity_path="/api/config"),
    "cast": ProtocolProfile("cast", "multiroom_audio", tcp_ports=(8009, 8008)),
    "tplink": ProtocolProfile("tplink", "local_wifi", tcp_ports=(9999, 80)),
    "yeelight": ProtocolProfile("yeelight", "local_wifi", tcp_ports=(55443,)),
    "xiaomi_miio": ProtocolProfile("xiaomi_miio", "wifi_cloud_lan", udp_ports=(54321,)),
    "mqtt": ProtocolProfile("mqtt", "mesh_bus", tcp_ports=(1883,), unique_subnet_safe=True),
    "zha": ProtocolProfile("zha", "mesh_bus", tcp_ports=(6638,), unique_subnet_safe=True),
    "zwave_js": ProtocolProfile("zwave_js", "mesh_bus", tcp_ports=(3000,)),
    "matter": ProtocolProfile("matter", "mesh_bus", tcp_ports=(5580,)),
    "modbus": ProtocolProfile("modbus", "building_bus", tcp_ports=(502,), unique_subnet_safe=True),
    "knx": ProtocolProfile("knx", "building_bus", tcp_ports=(3671,), udp_ports=(3671,)),
}

CLOUD_TO_LOCAL_TWIN_DOMAINS: dict[str, tuple[str, ...]] = {
    "ewelink": ("sonoff", "shelly", "esphome", "mqtt"),
    "tuya": ("localtuya", "tuya_local", "esphome", "mqtt"),
}

HOST_DATA_KEYS = ("host", "ip_address", "ip", "address")


def is_private_ipv4(value: str) -> bool:
    """True only for RFC1918 private unicast IPv4 addresses."""
    if not isinstance(value, str):
        return False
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


def normalize_mac(value: str | None) -> str | None:
    """Normalize any MAC representation (`AA-BB-CC...`, `aabb.ccdd...`) to `aa:bb:cc:dd:ee:ff`."""
    if not isinstance(value, str) or not value.strip():
        return None
    hex_only = re.sub(r"[^0-9a-fA-F]", "", value).lower()
    if _MAC_HEX_RE.fullmatch(hex_only) is None or hex_only in ("000000000000", "ffffffffffff"):
        return None
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def anon_ref(prefix: str, salt: str, raw: str) -> str:
    """Deterministic installation-scoped opaque token — never reversible to IP/MAC."""
    digest = hashlib.sha256(f"{salt}:{prefix}:{raw}".encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"


def parse_arp_table(proc_arp_text: str = "", ip_neigh_text: str = "") -> dict[str, str]:
    """Parse `/proc/net/arp` and `ip neigh` output into `{normalized_mac: private_ipv4}`."""
    mapping: dict[str, str] = {}

    if proc_arp_text:
        for line in proc_arp_text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            ip_str, _hw_type, flags, mac_str = parts[0], parts[1], parts[2], parts[3]
            if flags == "0x0":  # Incomplete ARP entry
                continue
            mac = normalize_mac(mac_str)
            if mac and is_private_ipv4(ip_str):
                mapping[mac] = ip_str.strip()

    if ip_neigh_text:
        for line in ip_neigh_text.splitlines():
            parts = line.split()
            if not parts or not is_private_ipv4(parts[0]):
                continue
            state = parts[-1].upper()
            if state in ("FAILED", "INCOMPLETE", "NOARP"):
                continue
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = normalize_mac(parts[idx + 1])
                    if mac:
                        mapping[mac] = parts[0].strip()

    return mapping


def read_system_arp_table() -> dict[str, str]:
    """Read kernel ARP / neighbor table synchronously (call via executor job in HA)."""
    proc_text = ""
    neigh_text = ""
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            proc_text = fh.read()
    except OSError:
        pass
    try:
        res = subprocess.run(
            ["ip", "-4", "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
        if res.returncode == 0:
            neigh_text = res.stdout
    except Exception:
        pass
    return parse_arp_table(proc_text, neigh_text)


def build_broadlink_discovery_packet(local_ip: str = "0.0.0.0", source_port: int = 0) -> bytes:
    """Build standard 48-byte Broadlink `0x0006` UDP LAN discovery frame."""
    packet = bytearray(0x30)
    now = time.localtime()
    packet[0x08] = 0
    packet[0x0C] = now.tm_year & 0xFF
    packet[0x0D] = (now.tm_year >> 8) & 0xFF
    packet[0x0E] = now.tm_min
    packet[0x0F] = now.tm_hour
    packet[0x10] = int(str(now.tm_year)[-2:])
    packet[0x11] = now.tm_wday + 1
    packet[0x12] = now.tm_mday
    packet[0x13] = now.tm_mon
    try:
        ip_parts = [int(x) for x in local_ip.split(".")]
        if len(ip_parts) == 4:
            packet[0x18:0x1C] = bytes(reversed(ip_parts))
    except Exception:
        pass
    packet[0x1C] = source_port & 0xFF
    packet[0x1D] = (source_port >> 8) & 0xFF
    packet[0x26] = 0x06
    checksum = (0xBEAF + sum(packet)) & 0xFFFF
    packet[0x20] = checksum & 0xFF
    packet[0x21] = (checksum >> 8) & 0xFF
    return bytes(packet)


def parse_broadlink_discovery_response(packet: bytes, sender_ip: str) -> dict[str, Any] | None:
    """Parse Broadlink `0x0007` UDP discovery reply into `{ip, mac, devtype, is_locked}`."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) < 0x40:
        return None
    if not is_private_ipv4(sender_ip):
        return None
    devtype = int.from_bytes(packet[0x34:0x36], "little")
    # Broadlink replies encode the 6 MAC bytes in reverse order at 0x3a..0x40
    raw_mac_rev = ":".join(f"{b:02x}" for b in packet[0x3A:0x40][::-1])
    mac = normalize_mac(raw_mac_rev)
    if mac is None:
        return None
    is_locked = bool(packet[0x7F]) if len(packet) >= 0x80 else False
    return {
        "ip": sender_ip.strip(),
        "mac": mac,
        "devtype": devtype,
        "is_locked": is_locked,
    }


def probe_broadlink_lan_sync(timeout: float = 0.4) -> list[dict[str, Any]]:
    """Broadcast a single Broadlink UDP discovery probe and collect replies within `timeout`."""
    found: dict[str, dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(timeout)
        sock.bind(("0.0.0.0", 0))
        _, local_port = sock.getsockname()
        pkt = build_broadlink_discovery_packet("0.0.0.0", local_port)
        sock.sendto(pkt, ("255.255.255.255", 80))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            sock.settimeout(rem)
            try:
                data, addr = sock.recvfrom(512)
            except OSError:
                break
            parsed = parse_broadlink_discovery_response(data, addr[0])
            if parsed is not None:
                found[parsed["mac"]] = parsed
    except OSError:
        pass
    finally:
        sock.close()
    return list(found.values())


def parse_tuya_udp_payload(raw_bytes: bytes) -> dict[str, str] | None:
    """Extract `{ip, gwId, version}` from Tuya plaintext UDP 6666 broadcast frame."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) < 16:
        return None
    match = _TUYA_JSON_RE.search(bytes(raw_bytes))
    if match is None:
        return None
    try:
        obj = json.loads(match.group(0).decode("utf-8", errors="ignore"))
    except Exception:
        return None
    ip_val = str(obj.get("ip") or "").strip()
    gw_id = str(obj.get("gwId") or "").strip()
    if not is_private_ipv4(ip_val) or not gw_id:
        return None
    return {
        "ip": ip_val,
        "gwId": gw_id,
        "version": str(obj.get("version") or ""),
    }


def extract_http_hardware_identity(domain: str, body: str) -> dict[str, str | None]:
    """Extract hardware `mac` and/or `unique_id` from local HTTP discovery endpoints."""
    if not isinstance(body, str) or not body.strip():
        return {"mac": None, "unique_id": None}
    dom = domain.lower()
    if dom == "sonos":
        m = _RINCON_RE.search(body)
        return {"mac": None, "unique_id": m.group(1) if m else None}

    try:
        data = json.loads(body)
    except Exception:
        return {"mac": None, "unique_id": None}
    if not isinstance(data, dict):
        return {"mac": None, "unique_id": None}

    if dom == "shelly":
        return {
            "mac": normalize_mac(str(data.get("mac") or "")),
            "unique_id": str(data.get("id") or data.get("mac") or "") or None,
        }
    if dom == "blebox":
        dev = data.get("device") if isinstance(data.get("device"), dict) else data
        net = data.get("network") if isinstance(data.get("network"), dict) else {}
        return {
            "mac": normalize_mac(str(net.get("bssid") or dev.get("id") or "")),
            "unique_id": str(dev.get("id") or "") or None,
        }
    if dom == "wled":
        return {
            "mac": normalize_mac(str(data.get("mac") or "")),
            "unique_id": normalize_mac(str(data.get("mac") or "")),
        }
    if dom == "hue":
        return {
            "mac": normalize_mac(str(data.get("mac") or "")),
            "unique_id": str(data.get("bridgeid") or "").lower() or None,
        }
    return {
        "mac": normalize_mac(str(data.get("mac") or "")),
        "unique_id": str(data.get("id") or data.get("unique_id") or "") or None,
    }


async def default_tcp_probe(host: str, port: int, timeout: float = 0.35) -> bool:
    """Zero-payload TCP connect check with immediate socket close."""
    try:
        _r, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def default_http_fetch(host: str, port: int, path: str, timeout: float = 0.5) -> str | None:
    """Minimal stdlib async HTTP GET reader for local JSON/XML device identity endpoints."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        req = f"GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        raw = await asyncio.wait_for(reader.read(16384), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        parts = raw.split(b"\r\n\r\n", 1)
        if len(parts) != 2 or b" 200 " not in parts[0].splitlines()[0]:
            return None
        return parts[1].decode("utf-8", errors="ignore")
    except Exception:
        return None


async def resolve_moved_endpoint(
    *,
    domain: str,
    old_host: str | None,
    port: int | None = None,
    known_mac: str | None = None,
    known_unique_id: str | None = None,
    arp_map: dict[str, str] | None = None,
    mdns_records: list[dict[str, str]] | None = None,
    broadlink_devices: list[dict[str, Any]] | None = None,
    tuya_devices: list[dict[str, str]] | None = None,
    tcp_probe: Callable[[str, int], Awaitable[bool]] | None = None,
    http_fetch: Callable[[str, int, str], Awaitable[str | None]] | None = None,
    subnet_scanner: Callable[[str, int], Awaitable[str | None]] | None = None,
) -> dict[str, Any] | None:
    """Universal multi-protocol LAN endpoint resolver.

    Returns `{new_ip, method, confidence, is_locked}` ONLY when `old_host` is unreachable
    (or changed) and a verified hardware/protocol match identifies the moved endpoint.
    """
    prof = PROTOCOL_PROFILES.get(domain)
    check_tcp = tcp_probe or default_tcp_probe
    fetch_http = http_fetch or default_http_fetch
    norm_mac = normalize_mac(known_mac)
    norm_uid = (known_unique_id or "").strip() or None
    arp = arp_map or {}
    primary_port = port or (prof.tcp_ports[0] if prof and prof.tcp_ports else None)

    # If current host is alive on its expected TCP port, nothing moved (except Broadlink UDP lock check)
    if old_host and is_private_ipv4(old_host) and primary_port:
        if await check_tcp(old_host, primary_port):
            return None

    # 1. Broadlink UDP discovery (detects both moved IP AND cloud lock `is_locked`!)
    if domain == "broadlink" and broadlink_devices:
        for dev in broadlink_devices:
            dev_mac = normalize_mac(dev.get("mac"))
            dev_ip = str(dev.get("ip") or "")
            if norm_mac and dev_mac == norm_mac and is_private_ipv4(dev_ip):
                if dev_ip != old_host or dev.get("is_locked"):
                    return {
                        "new_ip": dev_ip,
                        "method": "broadlink_udp_mac",
                        "confidence": 1.0,
                        "is_locked": bool(dev.get("is_locked")),
                    }

    # 2. Exact Hardware MAC match in ARP / Neighbor table (works for Satel, Sonos, Shelly, Tuya, Hue, etc.)
    if norm_mac and norm_mac in arp:
        arp_ip = arp[norm_mac]
        if is_private_ipv4(arp_ip) and arp_ip != old_host:
            if primary_port is None or await check_tcp(arp_ip, primary_port):
                return {
                    "new_ip": arp_ip,
                    "method": "arp_mac_exact",
                    "confidence": 1.0,
                    "is_locked": False,
                }

    # 3. Tuya / LocalTuya UDP `gwId` match
    if domain in ("tuya", "localtuya", "tuya_local") and tuya_devices and norm_uid:
        for tdev in tuya_devices:
            if tdev.get("gwId") == norm_uid and is_private_ipv4(tdev.get("ip", "")):
                if tdev["ip"] != old_host:
                    return {
                        "new_ip": tdev["ip"],
                        "method": "tuya_udp_gwid",
                        "confidence": 0.99,
                        "is_locked": False,
                    }

    # 4. Zeroconf / mDNS / SSDP cache match
    if mdns_records:
        for rec in mdns_records:
            rec_ip = str(rec.get("ip") or "")
            if not is_private_ipv4(rec_ip) or rec_ip == old_host:
                continue
            rec_mac = normalize_mac(rec.get("mac"))
            rec_uid = (rec.get("unique_id") or "").strip()
            if (norm_mac and rec_mac == norm_mac) or (norm_uid and rec_uid and rec_uid.lower() == norm_uid.lower()):
                return {
                    "new_ip": rec_ip,
                    "method": "mdns_ssdp_identity",
                    "confidence": 0.99,
                    "is_locked": False,
                }

    # 5. Active HTTP identity probe across known ARP hosts (Sonos RINCON, Shelly, BleBox, WLED, Hue)
    if prof and prof.http_identity_path and (norm_mac or norm_uid) and arp:
        http_port = primary_port or 80
        unique_ips = sorted({ip for ip in arp.values() if is_private_ipv4(ip) and ip != old_host})[:48]
        for cand_ip in unique_ips:
            body = await fetch_http(cand_ip, http_port, prof.http_identity_path)
            if not body:
                continue
            ident = extract_http_hardware_identity(domain, body)
            id_mac = ident.get("mac")
            id_uid = ident.get("unique_id")
            if (norm_mac and id_mac == norm_mac) or (
                norm_uid and id_uid and id_uid.lower() == norm_uid.lower()
            ):
                return {
                    "new_ip": cand_ip,
                    "method": "http_device_identity",
                    "confidence": 0.99,
                    "is_locked": False,
                }

    # 6. Unique `/24` subnet signature fallback for dedicated controller ports (e.g. Satel 7094/7091, Modbus 502)
    if (
        subnet_scanner is not None
        and old_host
        and is_private_ipv4(old_host)
        and prof is not None
        and prof.unique_subnet_safe
    ):
        ports_to_try = list(prof.tcp_ports)
        if primary_port and primary_port not in ports_to_try:
            ports_to_try.insert(0, primary_port)
        for p_try in ports_to_try:
            sub_ip = await subnet_scanner(old_host, p_try)
            if sub_ip and is_private_ipv4(sub_ip) and sub_ip != old_host:
                return {
                    "new_ip": sub_ip,
                    "method": "unique_port_signature",
                    "confidence": 0.92,
                    "is_locked": False,
                }

    return None


def empty_observer_memory() -> dict[str, Any]:
    return {
        "schema": "helpdraft_observer_store/1",
        "fingerprints": {},  # entry_id -> {domain, mac, unique_id, last_host_ref, ip_churn_count, healthy_at}
        "attempts": {},      # target_key -> list[unix_ts]
        "rollbacks": [],     # bounded list of recent rollback events
        "auto_healed_pending_report": [],
    }


def can_attempt_repair(
    memory: dict[str, Any],
    target_key: str,
    now: float,
    *,
    cooldown: float = CIRCUIT_COOLDOWN_SECONDS,
    max_attempts: int = CIRCUIT_MAX_ATTEMPTS,
    window: float = CIRCUIT_WINDOW_SECONDS,
) -> bool:
    """Circuit breaker preventing infinite reload or IP-rewrite loops."""
    attempts_map = memory.setdefault("attempts", {})
    raw_list = attempts_map.get(target_key) or []
    recent = [float(ts) for ts in raw_list if (now - float(ts)) < window]
    attempts_map[target_key] = recent
    if len(recent) >= max_attempts:
        return False
    if recent and (now - max(recent)) < cooldown:
        return False
    return True


def record_repair_attempt(memory: dict[str, Any], target_key: str, now: float) -> None:
    attempts_map = memory.setdefault("attempts", {})
    recent = [float(ts) for ts in (attempts_map.get(target_key) or []) if (now - float(ts)) < CIRCUIT_WINDOW_SECONDS]
    recent.append(float(now))
    attempts_map[target_key] = recent[-10:]


def assert_zero_raw_lan_pii(payload: Any) -> None:
    """Fail-closed privacy check ensuring no raw IPv4 or MAC ever enters outbound telemetry."""
    serialized = json.dumps(payload, ensure_ascii=False)
    if _RAW_IPV4_RE.search(serialized) is not None:
        raise ValueError("Outbound observer telemetry contained a raw IPv4 address")
    if _RAW_MAC_RE.search(serialized) is not None:
        raise ValueError("Outbound observer telemetry contained a raw MAC address")


async def async_heal_config_entry_host(
    hass: Any,
    entry: Any,
    new_ip: str,
    *,
    memory: dict[str, Any],
    now: float,
    verify_delay: float = 1.5,
) -> dict[str, Any]:
    """Atomically update `ConfigEntry` host IP, reload, verify state, and roll back if setup fails."""
    if not is_private_ipv4(new_ip):
        return {"applied": False, "verified": False, "rolled_back": False, "reason": "invalid_ip"}

    target_key = f"ip:{entry.entry_id}"
    if not can_attempt_repair(memory, target_key, now):
        return {"applied": False, "verified": False, "rolled_back": False, "reason": "circuit_open"}

    previous_data = dict(getattr(entry, "data", {}) or {})
    host_key = next((k for k in HOST_DATA_KEYS if isinstance(previous_data.get(k), str)), None)
    if host_key is None or previous_data.get(host_key) == new_ip:
        return {"applied": False, "verified": False, "rolled_back": False, "reason": "no_host_key"}

    record_repair_attempt(memory, target_key, now)
    updated_data = dict(previous_data)
    updated_data[host_key] = new_ip

    hass.config_entries.async_update_entry(entry, data=updated_data)
    reload_ok = False
    try:
        reload_ok = bool(await hass.config_entries.async_reload(entry.entry_id))
    except Exception:
        reload_ok = False

    if verify_delay > 0:
        await asyncio.sleep(verify_delay)

    refreshed = hass.config_entries.async_get_entry(entry.entry_id) or entry
    state_val = str(getattr(refreshed.state, "value", refreshed.state)).lower()
    healthy = reload_ok and state_val in ("loaded", "not_loaded") and state_val not in (
        "setup_error",
        "migration_error",
        "failed_unload",
    )
    if state_val == "loaded":
        healthy = True

    if not healthy:
        # Automatic rollback to exact pre-change ConfigEntry data!
        hass.config_entries.async_update_entry(refreshed, data=previous_data)
        try:
            await hass.config_entries.async_reload(entry.entry_id)
        except Exception:
            pass
        rollbacks = memory.setdefault("rollbacks", [])
        rollbacks.append({"domain": str(entry.domain), "at": int(now)})
        memory["rollbacks"] = rollbacks[-20:]
        return {"applied": True, "verified": False, "rolled_back": True, "reason": "reload_failed"}

    return {"applied": True, "verified": True, "rolled_back": False, "reason": "ok"}


def _extract_entry_mac_and_devices(hass: Any, entry_id: str) -> tuple[str | None, int]:
    """Read known hardware MAC and child device count from HA `device_registry`."""
    try:
        from homeassistant.helpers import device_registry as dr

        dev_reg = dr.async_get(hass)
        devices = dr.async_entries_for_config_entry(dev_reg, entry_id)
    except Exception:
        return None, 0

    found_mac: str | None = None
    for dev in devices:
        for conn_type, conn_val in getattr(dev, "connections", set()) or set():
            if conn_type in ("mac", "bluetooth"):
                cand = normalize_mac(str(conn_val))
                if cand:
                    found_mac = cand
                    break
        if found_mac:
            break
    return found_mac, len(devices)


async def async_collect_and_observe(
    hass: Any,
    *,
    installation_salt: str,
    memory: dict[str, Any],
    auto_heal: bool = False,
    subnet_scanner: Callable[[str, int], Awaitable[str | None]] | None = None,
    verify_delay: float = 1.2,
) -> dict[str, Any]:
    """Collect privacy-redacted multi-vendor telemetry and optionally run safe Tier-A heals."""
    now = time.time()
    arp_map = await hass.async_add_executor_job(read_system_arp_table)
    inv_arp = {ip: mac for mac, ip in arp_map.items()}

    reauth_domains: set[str] = set()
    discovered_flows: list[dict[str, str]] = []
    seen_disc: set[tuple[str, str]] = set()

    try:
        for flow in hass.config_entries.flow.async_progress():
            handler = str(flow.get("handler") or "").strip()
            ctx = flow.get("context") or {}
            source = str(ctx.get("source") or "").strip()
            if not handler or handler == "helpdraft_home":
                continue
            if source == "reauth":
                reauth_domains.add(handler)
            elif source in ("zeroconf", "ssdp", "dhcp", "homekit", "integration_discovery", "bluetooth"):
                key = (handler, source)
                if key not in seen_disc and len(discovered_flows) < 12:
                    seen_disc.add(key)
                    discovered_flows.append({"domain": handler, "source": source})
    except Exception:
        pass

    entries = []
    try:
        entries = list(hass.config_entries.async_entries())
    except Exception:
        entries = []

    loaded_domains = {
        str(e.domain)
        for e in entries
        if str(getattr(e.state, "value", e.state)).lower() == "loaded"
    }

    fp_map = memory.setdefault("fingerprints", {})
    broadlink_cache: list[dict[str, Any]] | None = None
    integration_states: list[dict[str, Any]] = []
    healed_events: list[dict[str, Any]] = list(memory.get("auto_healed_pending_report") or [])

    for entry in entries:
        dom = str(entry.domain or "")
        if not dom or dom == "helpdraft_home":
            continue
        state_val = str(getattr(entry.state, "value", entry.state)).lower()
        data = dict(getattr(entry, "data", {}) or {})
        host_key = next((k for k in HOST_DATA_KEYS if isinstance(data.get(k), str)), None)
        host_val = str(data.get(host_key)).strip() if host_key else None
        if host_val and not is_private_ipv4(host_val):
            host_val = None
        port_val = data.get("port") if isinstance(data.get("port"), int) else None

        reg_mac, dev_count = _extract_entry_mac_and_devices(hass, entry.entry_id)
        if reg_mac is None and host_val and host_val in inv_arp:
            reg_mac = inv_arp[host_val]
        reg_mac = reg_mac or normalize_mac(str(data.get("mac") or ""))
        uid_val = str(getattr(entry, "unique_id", "") or "").strip() or None

        prev_fp = fp_map.get(entry.entry_id) if isinstance(fp_map.get(entry.entry_id), dict) else {}
        known_mac = reg_mac or normalize_mac(prev_fp.get("mac"))
        known_uid = uid_val or prev_fp.get("unique_id")
        host_ref = anon_ref("host", installation_salt, host_val) if host_val else None
        churn_count = int(prev_fp.get("ip_churn_count") or 0)

        if state_val == "loaded":
            if host_ref and prev_fp.get("last_host_ref") and prev_fp.get("last_host_ref") != host_ref:
                churn_count = min(99, churn_count + 1)
            fp_map[entry.entry_id] = {
                "domain": dom,
                "mac": known_mac,
                "unique_id": known_uid,
                "last_host_ref": host_ref,
                "ip_churn_count": churn_count,
                "healthy_at": int(now),
            }

        is_unhealthy = state_val in ("setup_error", "setup_retry", "failed_unload", "migration_error")
        has_reauth = dom in reauth_domains
        twin_domains = CLOUD_TO_LOCAL_TWIN_DOMAINS.get(dom, ())
        active_twin = next((td for td in twin_domains if td in loaded_domains), None)

        move_info: dict[str, Any] | None = None
        locked_device = False

        if (is_unhealthy or dom in ("broadlink", "satel_integra")) and (host_val or dom == "broadlink"):
            if dom == "broadlink" and broadlink_cache is None and is_unhealthy:
                broadlink_cache = await hass.async_add_executor_job(probe_broadlink_lan_sync)
            resolved = await resolve_moved_endpoint(
                domain=dom,
                old_host=host_val,
                port=port_val,
                known_mac=known_mac,
                known_unique_id=known_uid,
                arp_map=arp_map,
                broadlink_devices=broadlink_cache,
                subnet_scanner=subnet_scanner if is_unhealthy else None,
            )
            if resolved is not None:
                locked_device = bool(resolved.get("is_locked"))
                if resolved["new_ip"] != host_val:
                    move_info = {
                        "found": True,
                        "method": str(resolved["method"]),
                        "confidence": round(float(resolved["confidence"]), 2),
                    }
                    if auto_heal and not locked_device and float(resolved["confidence"]) >= 0.95:
                        heal_res = await async_heal_config_entry_host(
                            hass,
                            entry,
                            resolved["new_ip"],
                            memory=memory,
                            now=now,
                            verify_delay=verify_delay,
                        )
                        if heal_res.get("verified"):
                            state_val = "loaded"
                            is_unhealthy = False
                            move_info = None
                            healed_events.append({
                                "domain": dom,
                                "action": "heal_config_entry_ip",
                                "method": str(resolved["method"]),
                            })
                        elif heal_res.get("rolled_back"):
                            healed_events.append({
                                "domain": dom,
                                "action": "rollback_after_failed_ip_heal",
                                "method": str(resolved["method"]),
                            })

        # Silent Tier-A transient reload (e.g., eWeLink/Tuya/Sonos/MQTT overnight network blip without reauth)
        if auto_heal and is_unhealthy and not has_reauth and move_info is None:
            reload_key = f"reload:{entry.entry_id}"
            if can_attempt_repair(memory, reload_key, now):
                record_repair_attempt(memory, reload_key, now)
                try:
                    if await hass.config_entries.async_reload(entry.entry_id):
                        state_val = "loaded"
                        is_unhealthy = False
                        healed_events.append({
                            "domain": dom,
                            "action": "reload_transient_entry",
                            "method": "config_entry_reload",
                        })
                except Exception:
                    pass

        if is_unhealthy or has_reauth or move_info is not None or churn_count >= 2 or locked_device:
            if len(integration_states) < 24:
                integration_states.append({
                    "domain": dom,
                    "family": PROTOCOL_PROFILES[dom].family if dom in PROTOCOL_PROFILES else "general",
                    "state": state_val,
                    "device_count": min(500, dev_count),
                    "has_reauth": has_reauth,
                    "has_lan_host": host_val is not None,
                    "ip_churn_count": churn_count,
                    "local_twin_domain": active_twin,
                    "locked_device": locked_device,
                    "move_candidate": move_info,
                })

    memory["auto_healed_pending_report"] = healed_events[-12:]
    telemetry = {
        "schema": OBSERVER_SCHEMA,
        "observed_at": int(now),
        "arp_neighbors_count": min(500, len(arp_map)),
        "integrations": integration_states,
        "discovered_flows": discovered_flows,
        "auto_healed": list(memory["auto_healed_pending_report"]),
        "rollback_count": len(memory.get("rollbacks") or []),
    }
    assert_zero_raw_lan_pii(telemetry)
    return telemetry
