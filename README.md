# Iconic Home for Home Assistant (`v0.7.0`)

Oficjalny pakiet poĹ‚Ä…czeniowy i lokalny Obserwator sieci LAN **Iconic Home** dla **Home Assistant** â€” bez rÄ™cznego kopiowania plikĂłw.

---

## âšˇ Krok 1: Instalacja jednym klikniÄ™ciem (wybierz najwygodniejszÄ… opcjÄ™)

### Opcja A â€” Home Assistant OS (Zalecane, 0 plikĂłw, nie wymaga HACS)
Kliknij przycisk poniĹĽej, zatwierdĹş dodanie repozytorium w swoim Home Assistant, a nastÄ™pnie kliknij **Zainstaluj** i **Uruchom** przy dodatku **Iconic Home â€” Automatyczny Instalator**:

[![Dodaj dodatek Iconic Home do Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fband123445%2Ficonic-home-ha)

### Opcja B â€” Przez HACS (1 klik)
JeĹ›li korzystasz z HACS (np. Home Assistant Docker / Container):

[![OtwĂłrz repozytorium w HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=band123445&repository=iconic-home-ha&category=integration)

### Opcja C â€” Ekspresowa komenda w zakĹ‚adce Terminal HA (3 sekundy)
Wklej poniĹĽszÄ… komendÄ™ w dodatku **Terminal** w Home Assistant:

```sh
curl -fsSL https://raw.githubusercontent.com/band123445/iconic-home-ha/main/install.sh | sh
```

---

## đź”— Krok 2: Aktywacja parowania w przeglÄ…darce (1 klik)

Po zainstalowaniu i ponownym uruchomieniu Home Assistant kliknij poniĹĽszy przycisk, aby od razu rozpoczÄ…Ä‡ parowanie z kontem **Iconic Home**:

[![Dodaj integracjÄ™ Iconic Home](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=helpdraft_home)

---

## âś¦ Co zapewnia wtyczka Iconic Home v0.7.0?
- **Parowanie w przeglÄ…darce (Ed25519 B1)** bez generowania i wklejania dĹ‚ugowiecznych tokenĂłw dostÄ™powych.
- **Iconic Autonomous Observer (Edge LAN):** automatyczne wykrywanie zmienionych adresĂłw IP w sieci lokalnej (ARP/MAC, Satel ETHM-1, eWeLink/Sonoff, Tuya/LocalTuya, Broadlink, Sonos, Shelly, BleBox, WLED, ESPHome, Hue) z automatycznym rollbackiem przy bĹ‚Ä™dzie.
- **100% prywatnoĹ›ci:** ruch wyĹ‚Ä…cznie wychodzÄ…cy, brak eksportu surowych adresĂłw IP/MAC i sygnaĹ‚Ăłw obecnoĹ›ci, fizyczny wyĹ‚Ä…cznik bezpieczeĹ„stwa.
- **Automatyczne aktualizacje w tle:** od wersji `v0.6.3+` wtyczka aktualizuje siÄ™ juĹĽ caĹ‚kowicie automatycznie.
