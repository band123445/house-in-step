#!/bin/sh
# Iconic Home â€” Official 3-Second Auto-Installer for Home Assistant (v0.7.0)
set -eu

BUNDLE_URL="https://raw.githubusercontent.com/band123445/iconic-home-ha/main/bundle.json"

echo "âś¦ Iconic Home â€” Automatyczna instalacja wtyczki Home Assistant (v0.7.0)..."

CONFIG_DIR=""
for cand in /config /homeassistant /usr/share/hassio/homeassistant "$HOME/.homeassistant"; do
  if [ -d "$cand" ] && [ -f "$cand/configuration.yaml" ]; then
    CONFIG_DIR="$cand"
    break
  fi
done

if [ -z "$CONFIG_DIR" ]; then
  echo "âś– Nie znaleziono katalogu configuration.yaml Home Assistant." >&2
  exit 1
fi

export ICONIC_CONFIG_DIR="$CONFIG_DIR"
export ICONIC_BUNDLE_URL="$BUNDLE_URL"

python3 - <<'PY'
import base64, hashlib, json, os, pathlib, shutil, urllib.request

cfg = pathlib.Path(os.environ["ICONIC_CONFIG_DIR"])
url = os.environ["ICONIC_BUNDLE_URL"]
with urllib.request.urlopen(url, timeout=20) as resp:
    bundle = json.loads(resp.read().decode("utf-8"))

files = bundle["files"]
canonical = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
actual_sha = hashlib.sha256(canonical).hexdigest()
if actual_sha != bundle["sha256"]:
    raise SystemExit("SHA-256 verification failed!")

comp_dir = (cfg / "custom_components" / "helpdraft_home").resolve()
comp_dir.mkdir(parents=True, exist_ok=True)
for pyc in comp_dir.rglob("__pycache__"):
    shutil.rmtree(pyc, ignore_errors=True)

for rel, b64 in files.items():
    if ".." in rel:
        raise SystemExit("Unsafe path in bundle")
    dest = (comp_dir / rel).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_bytes(base64.b64decode(b64))
    os.replace(tmp, dest)

print(f"âś“ Zainstalowano zweryfikowany pakiet Iconic Home v{bundle['version']} w {comp_dir}")
PY

if command -v ha >/dev/null 2>&1; then
  echo "â†» RestartujÄ™ Home Assistant Core (ha core restart)..."
  ha core restart >/dev/null 2>&1 &
  echo "âś“ Gotowe! Home Assistant uruchamia siÄ™ ponownie z Iconic Home v0.7.0."
elif [ -n "${SUPERVISOR_TOKEN:-}" ]; then
  echo "â†» RestartujÄ™ Home Assistant Core przez Supervisor API..."
  curl -fsSL -X POST -H "Authorization: Bearer $SUPERVISOR_TOKEN" http://supervisor/core/api/services/homeassistant/restart >/dev/null 2>&1 || true
  echo "âś“ Gotowe! Home Assistant uruchamia siÄ™ ponownie z Iconic Home v0.7.0."
else
  echo "âś“ Pliki wgrane! Uruchom ponownie Home Assistant, aby aktywowaÄ‡ Iconic Home v0.7.0."
fi
