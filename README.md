# WiCellLog v2.0 — Android Wi-Fi 6E/7 Site Survey, Pro LAN/Security Toolkit & 5G/LTE Antenna Alignment Suite

**44 Integrated Pro Features • Floor Plan Wi-Fi Heatmaps (IDW + PNG) • Geiger Audio Signal Finder • 802.11k/v/r/PMF/MLO/DFS • Offline Wi-Fi QR • Bufferbloat (A+–F) & WAN/LAN Mini-iPerf • LAN Intruder Watchlist • Continuous Host Watcher • Visual Traceroute & Path MTU • SSL/TLS, CGNAT & Router Vulnerability Auditor • 5G/LTE Antenna Alignment Compass & Sector Cones • RF Calculator • Home Screen Widget • CSV / JSON / GeoJSON / KML / WiGLE / Report**

[English](#english) · [Latviešu](#latviešu) · [Download APK (Releases)](https://github.com/viktors1982/WiCellLog/releases/latest) · [Research & All 44 Features](docs/RESEARCH_AND_FEATURES.md) · [Privacy Policy](PRIVACY.md)

> Native Android application built with **Kotlin 2.0**, **Jetpack Compose (Material 3 + OLED Pure Black `#000000`)**, **Room SQLite v2 (`exportSchema = true`, verified `MIGRATION_1_2`)**, **DataStore**, **WorkManager**, **osmdroid (OpenStreetMap, zero API keys)**, and a **Live Home Screen Widget**. Targets **Android 16 (`compileSdk / targetSdk 36`)** and supports **Android 8.0+ (API 26+)** with zero ads, zero subscriptions, English default UI, and full **Latvian (`lv`)** localization.

---

## English

### Highlights (44 Integrated Features — v1.0 Base 24 + v2.0 Pro Boost 20)

1. **Wi-Fi 6E / Wi-Fi 7 Spectrum, Site Survey Heatmap & Security Suite**
   - Live connected Wi-Fi card (SSID, BSSID, RSSI, Tx/Rx Mbps, Wi-Fi 4/5/6/6E/7, band, channel, `20–320 MHz` width, IPv4/IPv6, gateway, DNS, OUI vendor, `A+`–`D` grade) + **Real-World Activity Readiness** (4K Stream / Gaming / Video Call / VoIP).
   - Interactive **2.4 / 5 / 6 GHz Channel Spectrum Graph**, **Best-Channel Recommender** with **5 GHz DFS Radar** warnings, and **Multi-AP RSSI Time-Series Chart**.
   - **Interactive Floor Plan Wi-Fi Heatmap** (import floor plan image or use grid, tap-to-drop RSSI survey pins, IDW thermal coverage interpolation, opacity control, 1-tap **PNG export**) + **Geiger-Counter Acoustic Signal Finder** (hands-free audio pitch/click tracker for any AP or cellular band).
   - **802.11k / 802.11v / 802.11r Fast-Roaming, PMF (802.11w) & Wi-Fi 7 MLO Beacon IE Decoder**, **Evil-Twin / Rogue AP Auditor**, Mesh group detection, and **100% Offline Wi-Fi QR Code Generator** (pure-Kotlin ISO/IEC 18004 encoder).

2. **Pro Non-Root LAN, Monitoring, Speed & Security Toolkit (Android 10–16 Safe)**
   - **LAN Subnet Scanner + Intruder Detector & Trusted Device Watchlist**: Parallel ICMP + TCP + reverse DNS discovery with Room-persisted known devices, **NEW Intruder alerts**, 1-tap Trust/Untrust, and custom device nicknames.
   - **Continuous Host / Server Uptime Watcher**: Watch routers, Home Assistant, NAS, or TCP ports with automated health checks, live Uptime %, RTT, and DOWN/UP event logs.
   - **Bufferbloat Grade (`A+`–`F`) & Multi-Stream WAN Speed Test**: Measures unloaded baseline RTT vs loaded download/upload latency (`+Δ ms`) + **Local LAN TCP Throughput Benchmark (Mini-iPerf Client & Server)**.
   - **Visual Hop-by-Hop Traceroute** (non-root ICMP TTL explorer with private/CGNAT tags) & **Path MTU Discovery (PMTUD)** binary search.
   - **Security Auditors**: **SSL/TLS Certificate & HTTP Header Inspector** (`TLS 1.3`, expiry, SHA-256, HSTS/CSP/XFO), **CGNAT / Double-NAT / IPv6 / Private DNS / Captive Portal Audit**, and **Router Vulnerability & UPnP Auditor**.
   - **TCP Port Scanner & Banner Grabber**, **mDNS/Bonjour & SSDP/UPnP Browser**, **Ping & RFC-3550 Jitter Monitor**, **UDP DNS Resolver Race**, **Local-vs-WAN Bottleneck Isolator**, **Wake-on-LAN**, **IPv4 CIDR Calculator**, on-demand **Public IP**, and keyless **RDAP / WHOIS Inspector**.

3. **5G NR (SA/NSA), LTE Tower Mapping, Antenna Alignment & RF Engineering**
   - Deep **Dual-SIM** radio telemetry (`5G SA`, `5G NSA`, `4G LTE`, `3G`, `2G`, RSRP, RSRQ, SINR, CQI, PCI, TAC/LAC, CI/NCI, eNB/gNB + Sector, TA distance, 3GPP EARFCN/NR-ARFCN decoding, neighbor cells) + **3GPP Carrier Aggregation & Peak PHY Estimator** (`2×2`/`4×4` MIMO).
   - **5G / LTE Directional Antenna Alignment Studio**: Live magnetic compass heading, target tower alignment cue, **Peak-Hold RSRP/SINR & Best Azimuth**, and hands-free Geiger audio.
   - **Offline RF Engineering Calculator**: 3GPP `eNB/gNB ↔ Cell ID`, `EARFCN/NR-ARFCN ↔ MHz`, and **FSPL & 1st Fresnel Zone Radius** calculator.
   - **4-Tier Cell Tower Location Engine** (Local Room DB / Offline OpenCelliD CSV → BeaconDB → optional OpenCelliD API → On-Device RF Triangulation) + **Interactive OpenStreetMap** with toggleable **60° Sector Cone**, **RSRP Coverage Dots**, and **OLED Dark Map** layers.

4. **Drive-Test Logging, Home Screen Widget, Floating RF HUD & 6 Export Formats**
   - Foreground Drive-Test logger, **Live OLED Home Screen Widget**, **Floating RF HUD**, Quick Settings Tile, RF Handoff / Intruder / Host Downtime Event Log.
   - 1-tap shareable exports: **CSV**, **JSON**, **GeoJSON**, **Google Earth KML**, **WiGLE v1.4 CSV (Wardriving)**, **Heatmap PNG**, and **Markdown Diagnostic Report**.

### Tech Stack

| Layer | Technology |
|---|---|
| Language & UI | Kotlin 2.0, Jetpack Compose (Material 3, Material You + OLED Pure Black `#000000`, Edge-to-Edge) |
| Maps & Geolocation | `osmdroid` 6.1.20 (OpenStreetMap, keyless, `cacheDir` tile storage), native `LocationManager`, BeaconDB + OpenCelliD CSV + RF Triangulation |
| Persistence | Room 2.7 (`exportSchema = true`) + Jetpack DataStore Preferences |
| Background | `LifecycleService` (`location\|specialUse` FGS), `WorkManager` retention, `TileService`, `WindowManager` Floating HUD |
| CI & Testing | GitHub Actions (`android-ci.yml`), JUnit 4, Kotlin Coroutines Test |
| Compatibility | `minSdk 26` (Android 8.0) → `compileSdk / targetSdk 36` (Android 16) |

### Direct APK Download (No Android Studio Required)

Download the latest auto-built installable `.apk` directly on your Android phone from **[GitHub Releases](https://github.com/viktors1982/WiCellLog/releases/latest)** (tap `WiCellLog-v*-debug.apk` under **Assets**).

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

### Galvenās iespējas (44 integrētas funkcijas — v1.0 bāzes 24 + v2.0 Pro 20)

1. **Wi-Fi 6E/7 spektra, telpu siltumkartes un drošības analizators**
   - Reāllaika Wi-Fi karte (`20–320 MHz`, OUI ražotāji, `A+`–`D` atzīme) + **savienojuma gatavības vērtējums** (4K video, spēles, videozvani, VoIP).
   - **2.4 / 5 / 6 GHz kanālu spektra grafiks**, brīvāko kanālu ieteicējs ar **5 GHz DFS radara** brīdinājumiem un **vairāku AP signāla laika grafiks**.
   - **Interaktīva telpu plāna Wi-Fi siltumkarte** (plāna attēla imports, IDW pārklājuma aprēķins, **PNG eksports**) + **Geigera skaņas signāla meklētājs**.
   - **802.11k/v/r viesabonēšanas, PMF (802.11w) un Wi-Fi 7 MLO dekoders**, **Evil-Twin / Rogue AP audits** un **100% bezsaistes Wi-Fi QR koda ģenerators**.

2. **Pro LAN tīkla, drošības un ātruma diagnostikas rīkkopa (bez Root, Android 10–16)**
   - **LAN apakštīkla skeneris ar svešu ierīču (Intruder) brīdinājumiem**, uzticamo ierīču sarakstu un pielāgotiem ierīču nosaukumiem.
   - **Nepārtrauktais serveru pieejamības uzraugs (Host Watcher)** ar tiešsaistes % un pārrāvumu žurnālu.
   - **Bufferbloat (`A+`–`F`) un WAN ātruma tests** (tukšgaitas pret noslogotu aizturi) + **lokālā LAN Mini-iPerf ātruma tests** (klients un serveris).
   - **Vizuālais Traceroute pa mezgliem**, **Path MTU noteikšana (PMTUD)**, **SSL/TLS sertifikātu un HTTP galveņu inspektors**, **CGNAT / dubultā NAT / IPv6 / portāla audits** un **maršrutētāja ievainojamību / UPnP audits**.
   - **TCP portu skeneris**, **mDNS/UPnP pārlūks**, **Ping/Jitter**, **DNS ātruma tests**, **Wake-on-LAN**, **IPv4 CIDR kalkulators**, **publiskā IP** un **WHOIS / RDAP inspektors**.

3. **5G NR / LTE torņu karte, antenas regulēšana un RF inženierija**
   - **Dual-SIM** radio telemetrija (`5G SA/NSA`, `4G LTE`, `3G`, `2G`), **3GPP nesēju agregācijas (CA) maks. PHY novērtējums** un **5G/LTE virzienantenas regulēšanas režīms** ar magnētisko kompasu, maks. RSRP/SINR fiksāciju un Geigera skaņu.
   - **Bezsaistes RF kalkulators** (`eNB/gNB ↔ Cell ID`, `EARFCN/NR-ARFCN ↔ MHz`, FSPL un 1. Freneļa zona).
   - **4 līmeņu torņu lokācijas dzinējs** un **OpenStreetMap karte** ar pārslēdzamu **60° sektora konusu**, **RSRP pārklājuma punktiem** un **tumšo OLED kartes režīmu**.

4. **Drive-Test žurnalēšana, sākuma ekrāna logrīks, peldošais RF HUD un eksports**
   - Fona Drive-Test sesijas, **sākuma ekrāna RF logrīks**, **peldošais RF HUD**, Quick Settings flīze un eksports uz **CSV**, **JSON**, **GeoJSON**, **KML**, **WiGLE v1.4 CSV**, **Heatmap PNG** un **Markdown diagnostikas atskaiti**.

### Tiešā APK lejupielāde (bez Android Studio)

Lejupielādē gatavu `.apk` pa tiešo Android telefonā sadaļā **[GitHub Releases](https://github.com/viktors1982/WiCellLog/releases/latest)** *(spied uz `WiCellLog-v*-debug.apk` pie **Assets**)*.
