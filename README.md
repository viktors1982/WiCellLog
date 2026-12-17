# WiCellLog v1.0 — Android Wi-Fi 6E/7, LAN Toolkit & 5G/LTE Cell Tower Analyzer

**2.4 / 5 / 6 GHz Spectrum (320 MHz) • Channel Recommender • WPA3 & Evil-Twin Auditor • Non-Root LAN & TCP Port Scanner • mDNS/UPnP • Ping/Jitter & DNS Race • 5G SA/NSA & LTE Band Decoder • 4-Tier Cell Tower Geolocation & OpenStreetMap • Floating RF HUD • CSV / JSON / GeoJSON / KML**

[English](#english) · [Latviešu](#latviešu) · [Research & 24 Features](docs/RESEARCH_AND_FEATURES.md) · [Privacy Policy](PRIVACY.md)

> Native Android application built with **Kotlin 2.0**, **Jetpack Compose (Material 3 + OLED Pure Black `#000000`)**, **Room SQLite (`exportSchema = true`)**, **DataStore**, **WorkManager**, and **osmdroid (OpenStreetMap, zero API keys)**. Targets **Android 16 (`compileSdk / targetSdk 36`)** and supports **Android 8.0+ (API 26+)** with zero ads, zero subscriptions, English default UI, and full **Latvian (`lv`)** localization.

---

## English

### Highlights (24 Integrated Features)

1. **Wi-Fi 6E / Wi-Fi 7 Spectrum & Security Analyzer**
   - Live connected Wi-Fi card (SSID, BSSID, RSSI, Tx/Rx Mbps, Wi-Fi 4/5/6/6E/7, band, channel, `20–320 MHz` width, IPv4/IPv6, gateway, DNS, OUI vendor, `A+`–`D` grade).
   - Interactive **2.4 / 5 / 6 GHz Channel Spectrum Graph** with co-channel & adjacent-channel **Best-Channel Recommender**.
   - **AP Directory** with bundled offline **IEEE OUI vendor database** (MikroTik, Ubiquiti, TP-Link, ASUS, Teltonika, FRITZ!Box, Espressif, Synology, etc.), Mesh group detection, and transparent Android `4 scans / 2 min` throttle counter.
   - **Security & Evil-Twin Auditor** (WPA3-SAE, OWE, WPA2, WEP, Open, WPS, mixed-security SSID alerts) + **Room-by-Room Walk-Test** dead-zone mapper.

2. **Non-Root LAN & Network Diagnostic Toolkit (Android 10–16 Safe)**
   - **LAN Subnet Scanner**: Parallel ICMP + multi-port TCP connect probes + reverse DNS + device classification (tap any host to launch a Port Scan).
   - **TCP Port Scanner & Banner Grabber**: Top 25 Common, Web & Admin, Smart Home & IoT, Ports `1–1024`, or custom ranges (`22, 80, 8000-8090`) with HTTP/SSH banner grabbing.
   - **mDNS / Bonjour & SSDP / UPnP Service Browser** using Android `NsdManager` + multicast `M-SEARCH` (`MulticastLock`).
   - **Ping & RFC-3550 Jitter Monitor**, **UDP DNS Resolver Race** (System vs. `1.1.1.1` / `8.8.8.8` / `9.9.9.9` / AdGuard), **Local-vs-WAN Lag Bottleneck Isolator**, **Wake-on-LAN Magic Packet Sender**, **IPv4 CIDR Calculator**, and opt-in **On-Demand Public IP** lookup.

3. **5G NR (SA/NSA), LTE & Cell Tower Geolocation + OpenStreetMap**
   - Deep **Dual-SIM** radio telemetry: `5G SA`, `5G NSA`, `4G LTE`, `3G`, `2G`, RSRP, RSRQ, SINR, CQI, PCI/PSC, TAC/LAC, CI/NCI, eNB/gNB + Sector ID, Timing Advance distance, and 3GPP **EARFCN / NR-ARFCN** band & MHz decoding + neighbor cell list.
   - **4-Tier Cell Tower Location Engine**:
     1. Local Room cache & offline imported **OpenCelliD CSV** country snapshots
     2. **BeaconDB** keyless public geolocation API (`https://api.beacondb.net/v1/geolocate`)
     3. Optional **OpenCelliD API** (user-supplied free key)
     4. **On-Device RF Triangulation** (signal-weighted centroid + 3GPP Timing Advance distance ring)
   - **Interactive OpenStreetMap Tower Map (`osmdroid`)**: Device GPS marker, serving tower pin & range circle, link line, TA radius circle, color-coded RSRP drive-test track, and a live **Compass Azimuth Bearing HUD**.

4. **Drive-Test Logging, Floating RF HUD & Multi-Format Exports**
   - Foreground Drive-Test session logger + **RF Handoff / Roaming / Low-Signal Event Log** + Android Quick Settings Tile.
   - Draggable or click-through **Floating RF HUD** (`5G n78 -84dBm • Wi-Fi -51dBm`).
   - 1-tap export to **CSV**, **JSON**, **GeoJSON** (QGIS/Kepler.gl), and **Google Earth KML** (color-coded RSRP pins + RF track + tower pins).

### Tech Stack

| Layer | Technology |
|---|---|
| Language & UI | Kotlin 2.0, Jetpack Compose (Material 3, Material You + OLED Pure Black `#000000`, Edge-to-Edge) |
| Maps & Geolocation | `osmdroid` 6.1.20 (OpenStreetMap, keyless, `cacheDir` tile storage), native `LocationManager`, BeaconDB + OpenCelliD CSV + RF Triangulation |
| Persistence | Room 2.7 (`exportSchema = true`) + Jetpack DataStore Preferences |
| Background | `LifecycleService` (`location\|specialUse` FGS), `WorkManager` retention, `TileService`, `WindowManager` Floating HUD |
| CI & Testing | GitHub Actions (`android-ci.yml`), JUnit 4, Kotlin Coroutines Test |
| Compatibility | `minSdk 26` (Android 8.0) → `compileSdk / targetSdk 36` (Android 16) |

### Building & Testing

```bash
git clone https://github.com/viktors1982/WiCellLog.git
cd WiCellLog
gradle testDebugUnitTest lintDebug assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

---

## Latviešu

**WiCellLog** ir bezmaksas, privātumu cienoša natīva Android **Wi-Fi (2.4 / 5 / 6 GHz), lokālā tīkla (LAN) un mobilo tīklu (5G SA/NSA, 4G LTE, 3G, 2G) analizatora un torņu kartēšanas** aplikācija (Kotlin + Jetpack Compose Material 3 + OLED Pure Black + Room SQLite + OpenStreetMap). Noklusējuma valoda ir angļu, ar pilnu **latviešu** tulkojumu sadaļā *Iestatījumi*.

### Galvenās iespējas (24 integrētas funkcijas)

1. **Wi-Fi 6E/7 spektra, kanālu un drošības analizators**
   - Reāllaika Wi-Fi karte (SSID, BSSID, RSSI, Tx/Rx Mbps, Wi-Fi 4/5/6/6E/7, kanāla platums līdz `320 MHz`, IP/Gateway/DNS, ražotāja OUI, atzīme `A+`–`D`).
   - **2.4 / 5 / 6 GHz kanālu spektra grafiks** un automātisks **brīvāko kanālu ieteicējs**.
   - Piekļuves punktu katalogs ar iebūvētu bezsaistes **OUI ražotāju datubāzi** (MikroTik, Ubiquiti, TP-Link, ASUS, Teltonika u.c.), Mesh grupu noteikšanu un Android skenēšanas limita (`4 / 2 min`) indikatoru.
   - **Drošības un Evil-Twin / Rogue AP audits** (WPA3, OWE, WPA2, WEP, Open, WPS) + telpu **Walk-Test** signāla mērītājs.

2. **LAN tīkla un diagnostikas rīkkopa (bez Root, Android 10–16)**
   - **LAN apakštīkla skeneris** (paralēli ICMP + TCP savienojumi + Reverse DNS + ierīču atpazīšana).
   - **TCP portu skeneris un banneru nolasītājs** (populārākie 25 porti, Web/Admin, Smart Home/IoT, porti `1–1024` vai pielāgots diapazons).
   - **mDNS / Bonjour un SSDP / UPnP** servisu meklētājs lokālajā tīklā.
   - **Ping, Jitter un pakešu zuduma monitors**, **DNS serveru ātruma tests** (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), **Lokālā Wi-Fi pret WAN aiztures noteicējs**, **Wake-on-LAN**, **IPv4 CIDR kalkulators** un publiskās IP pārbaude pēc pieprasījuma.

3. **5G NR / LTE radio analīze, mobilo torņu noteikšana un karte**
   - Detalizēta **Dual-SIM** radio telemetrija: `5G SA`, `5G NSA`, `4G LTE`, `3G`, `2G`, RSRP, RSRQ, SINR, PCI, TAC/LAC, CI/NCI, eNB/gNB + sektors, Timing Advance attālums un 3GPP **EARFCN / NR-ARFCN** joslu dekodēšana (`B3, B7, B20, B28, n28, n78` u.c.) + kaimiņu šūnas.
   - **4 līmeņu torņa lokācijas dzinējs**: lokālā SQLite / bezsaistes **OpenCelliD CSV** importa datubāze → **BeaconDB** (bez API atslēgas) → pēc izvēles OpenCelliD API → lokāla **RF triangulācija un Timing Advance rādiuss**.
   - **Interaktīva OpenStreetMap torņu karte** ar ierīces pozīciju, aktīvā torņa tapu, savienojuma līniju, **azimuta kompasu**, TA attāluma riņķi un krāsainu RSRP Drive-Test maršrutu.

4. **Drive-Test žurnalēšana, peldošais RF HUD un eksports**
   - Fona Drive-Test sesiju ierakstīšana, pārslēgšanās (*handoff* / *roaming*) notikumu žurnāls, Quick Settings flīze, **peldošais RF HUD** un 1-pieskāriena eksports uz **CSV**, **JSON**, **GeoJSON** un **Google Earth KML**.
