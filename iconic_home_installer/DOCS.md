# Iconic Home Bridge Installer (`v0.7.1`)

Official Home Assistant OS companion add-on that automatically installs and updates the **Iconic Home** integration (`custom_components/helpdraft_home`) without manual file copying or SSH setup.

## How it works

1. Click **Install** and **Start** on this add-on.
2. The add-on unpacks the SHA-256 verified Iconic Home `v0.7.1` integration into `/homeassistant/custom_components/helpdraft_home` and restarts Home Assistant Core automatically when an upgrade is applied.
3. Open **Settings -> Devices & services -> Add integration -> Iconic Home** (or return to your Iconic Home onboarding tab) and choose **Sign in with your browser**.

## Multi-language support

The installed Iconic Home integration automatically adapts to your Home Assistant user language (`en`, `pl`, `de`, `fr`, `es`).

## Privacy & Security

- Outbound-only HTTPS connection with local Ed25519 key pair generated inside your Home Assistant.
- Raw LAN IPv4 and MAC addresses stay strictly inside your local Home Assistant storage.
