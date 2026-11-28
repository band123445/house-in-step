# Iconic Home for Home Assistant (`v0.7.3`)

**Beyond smart living.** Official Home Assistant integration, 1-click HAOS installer add-on, and local **Autonomous LAN Observer** for **Iconic Home**.

---

## Step 1: 1-Click Installation

Choose whichever method best fits your Home Assistant setup:

### Option A - Home Assistant OS Add-on (Recommended, zero files, no HACS required)

Click the button below to add this repository to your Home Assistant Add-on Store, then click **Install** and **Start** on **Iconic Home Bridge Installer**:

[![Add Iconic Home Add-on Repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fband123445%2Ficonic-home-ha)

### Option B - HACS / Home Assistant Marketplace

If you use HACS or Home Assistant Container / Core:

[![Open repository in HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=band123445&repository=iconic-home-ha&category=integration)

### Option C - Quick POSIX Terminal Command (3 seconds)

Paste the following command into the Home Assistant **Terminal** add-on or SSH shell:

```sh
curl -fsSL https://raw.githubusercontent.com/band123445/iconic-home-ha/main/install.sh | sh
```

---

## Step 2: Pair in Your Browser

Once installed and Home Assistant has restarted, launch the Iconic Home setup flow and select **Sign in with your browser**:

[![Start Iconic Home Config Flow](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=helpdraft_home)

---

## Key Capabilities (`v0.7.3`)

- **Browser Pairing (Ed25519):** Pair without creating or pasting long-lived Home Assistant access tokens. The private key never leaves your Home Assistant instance.
- **Autonomous LAN Observer:** Locally detects and heals changed DHCP IP addresses across common smart-home bridges and devices (ARP/MAC neighborhood, Satel ETHM-1, Sonoff/eWeLink LAN, Tuya/LocalTuya, Broadlink, Sonos, Shelly, BleBox, WLED, ESPHome, Philips Hue) with automatic rollback on failure.
- **Manual Priority Protection:** Respects physical wall-switch and manual changes in Home Assistant by pausing overlapping managed automations for your approved duration.
- **Multi-Language Support:** Built-in Home Assistant UI translations for **English (`en`)**, **Polish (`pl`)**, **German (`de`)**, **French (`fr`)**, and **Spanish (`es`)**.
- **Privacy by Design:** Outbound-only HTTPS connection; raw local IPv4 and MAC addresses remain strictly on your Home Assistant hardware.
