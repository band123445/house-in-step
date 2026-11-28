#!/usr/bin/env python3
"""Iconic Home Official HAOS Auto-Installer Add-on."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import time
import urllib.request
from pathlib import Path

REMOTE_BUNDLE_URL = "https://raw.githubusercontent.com/band123445/iconic-home-ha/main/bundle.json"
LOCAL_BUNDLE_PATH = Path("/opt/iconic_installer/bundle.json")


def semver(v: str) -> tuple[int, int, int]:
    parts = str(v or "0.0.0").split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return (0, 0, 0)
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def find_ha_config_dir() -> Path:
    for cand in (Path("/homeassistant"), Path("/config")):
        if cand.is_dir():
            return cand
    return Path("/config")


def load_best_bundle() -> dict:
    local = json.loads(LOCAL_BUNDLE_PATH.read_text(encoding="utf-8"))
    try:
        with urllib.request.urlopen(REMOTE_BUNDLE_URL, timeout=15) as resp:
            remote = json.loads(resp.read().decode("utf-8"))
        if semver(remote.get("version", "0.0.0")) >= semver(local.get("version", "0.0.0")):
            return remote
    except Exception:
        pass
    return local


def verify_and_install(cfg_dir: Path, bundle: dict) -> bool:
    files = bundle["files"]
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if hashlib.sha256(canonical).hexdigest() != bundle["sha256"]:
        raise RuntimeError("Bundle SHA-256 mismatch")

    comp_dir = cfg_dir / "custom_components" / "helpdraft_home"
    manifest_file = comp_dir / "manifest.json"
    installed_ver = "0.0.0"
    if manifest_file.is_file():
        try:
            installed_ver = str(json.loads(manifest_file.read_text(encoding="utf-8")).get("version") or "0.0.0")
        except Exception:
            installed_ver = "0.0.0"

    target_ver = str(bundle["version"])
    if semver(installed_ver) >= semver(target_ver):
        print(f"[Iconic Home] Integration already up to date (v{installed_ver}).", flush=True)
        return False

    comp_dir.mkdir(parents=True, exist_ok=True)
    for pyc in comp_dir.rglob("__pycache__"):
        shutil.rmtree(pyc, ignore_errors=True)

    for rel, b64 in files.items():
        if ".." in rel:
            continue
        dest = (comp_dir / rel).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(base64.b64decode(b64))
        os.replace(tmp, dest)

    print(f"[Iconic Home] Installed Iconic Home integration v{target_ver} (was v{installed_ver}).", flush=True)
    return True


def supervisor_post(path: str, payload: dict) -> None:
    token = os.environ.get("SUPERVISOR_TOKEN", "")
    if not token:
        return
    req = urllib.request.Request(
        f"http://supervisor/core/api/{path.lstrip('/')}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15):
            pass
    except Exception as exc:
        print(f"[Iconic Home] Supervisor API note: {exc}", flush=True)


def main() -> None:
    cfg_dir = find_ha_config_dir()
    first = True
    while True:
        try:
            bundle = load_best_bundle()
            changed = verify_and_install(cfg_dir, bundle)
            if changed:
                supervisor_post(
                    "services/persistent_notification/create",
                    {
                        "notification_id": "iconic_home_installed",
                        "title": "Iconic Home gotowe do poĹ‚Ä…czenia",
                        "message": "Wtyczka Iconic Home zostaĹ‚a zainstalowana automatycznie. Home Assistant uruchomi siÄ™ teraz ponownie, po czym dokoĹ„cz parowanie jednym klikniÄ™ciem.",
                    },
                )
                time.sleep(2)
                supervisor_post("services/homeassistant/restart", {})
            elif first:
                supervisor_post(
                    "services/persistent_notification/create",
                    {
                        "notification_id": "iconic_home_ready",
                        "title": "Iconic Home jest aktywne",
                        "message": "OtwĂłrz Ustawienia -> UrzÄ…dzenia oraz usĹ‚ugi -> Dodaj integracjÄ™ -> Iconic Home (lub wrĂłÄ‡ do przeglÄ…darki z otwartym kreatorem Iconic Home).",
                    },
                )
        except Exception as exc:
            print(f"[Iconic Home] Check error: {exc}", flush=True)
        first = False
        time.sleep(21600)  # Check every 6 hours


if __name__ == "__main__":
    main()
