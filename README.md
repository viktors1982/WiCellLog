# WiCellLog v3.0 — Android Wi-Fi 6E/7 Site Survey & Optimizer, Pro DNS/Gaming/LAN Toolkit & 5G/LTE Congestion & Antenna Suite

**66 Integrated Features • 1-Tap Auto Network Optimizer • QBSS Airtime Load & Sticky-Client Optimizer • Low-Latency Wi-Fi Lock & A/B Jitter Bench • 802.11mc RTT & Multi-Wall Planner • Full 10-Record DNS (`dig`), DoH/DoT Race, DNS Hijack/DNSSEC & SPF/DMARC Auditor • STUN RFC 5780 Gaming NAT • ITU-T G.107 VoIP MOS & 50-Pkt Burst • HTTP Timing Waterfall • NTP Clock Drift • BGP/ASN & RPKI • IPv6/EUI-64/TCP BDP • 5G/LTE Tower Congestion, Ping-Pong Stability, NTN Satellite, COST-231 Hata & Dual-SIM Compare • Before/After Snapshots (Room v3) • LAN Inventory CSV & Homelab Webhook**

[English](#english) · [Latviešu](#latviešu) · [Download APK (Releases)](https://github.com/viktors1982/WiCellLog/releases/latest) · [Research & All 66 Features](docs/RESEARCH_AND_FEATURES.md) · [Privacy Policy](PRIVACY.md)

> Native Android application built with **Kotlin 2.0**, **Jetpack Compose (Material 3 + OLED Pure Black `#000000`)**, **Room SQLite v3 (`exportSchema = true`, verified `MIGRATION_1_2` + `MIGRATION_2_3`)**, **DataStore**, **WorkManager**, **osmdroid (OpenStreetMap, zero API keys)**, and a **Live Home Screen Widget**. Targets **Android 16 (`compileSdk / targetSdk 36`)** and supports **Android 8.0+ (API 26+)** with zero ads, zero subscriptions, English default UI, and full **Latvian (`lv`)** localization.

---

## English

### Highlights (66 Integrated Features — v1.0 Base 24 + v2.0 Pro 20 + v3.0 Ultra Boost 22)

1. **1-Tap Auto Network Optimizer & Wi-Fi 6E/7 Spectrum, Airtime & Site-Survey Suite**
   - **Auto Network Optimizer Wizard** on Live Dashboard auditing Wi-Fi, Sticky-Client, Gateway latency, DNS Hijacking/DNSSEC, STUN NAT, and Cellular Congestion into a single `0–100` score + prioritized fix list.
   - **802.11e QBSS / BSS Load IE 11** live AP airtime utilization `%` & connected client count, **Sticky-Client & Band-Steering Optimizer** with **CCI vs. ACI** interference breakdown, **6 GHz PSC & Multi-Band Router Tuning Advisor**, **Android `WIFI_MODE_FULL_LOW_LATENCY` Lock** + A/B Jitter Comparator, and **802.11mc Wi-Fi RTT Hardware Ranging + ITU-R P.1238 Multi-Wall Indoor Planner**.
   - Live connected Wi-Fi card, **2.4 / 5 / 6 GHz Spectrum Graph**, **Best-Channel Recommender** + **5 GHz DFS warnings**, **Multi-AP Time-Series Chart**, **Interactive Floor Plan Wi-Fi Heatmap (IDW + PNG)**, **Geiger Audio Finder**, **802.11k/v/r/PMF/MLO Decoder**, **Evil-Twin Auditor**, and **100% Offline Wi-Fi QR Code Generator**.

2. **Ultra DNS, Gaming, Web, Transport & LAN Security Toolkit (Non-Root, Android 8–16)**
   - **DNS Pro Suite**: Wire-level **10-Record DNS Inspector (`dig`: A/AAAA/MX/TXT/NS/CNAME/SOA/SRV/CAA/PTR)** with TCP fallback, **Encrypted DNS Race (UDP :53 vs. DoT RFC 7858 :853 vs. DoH RFC 8484 :443)**, **DNS Hijacking / Transparent Proxy / DNSSEC & Leak Auditor**, and **Domain & Email Auth Auditor (`SPF` / `DMARC` / `CAA` / `MX`)**.
   - **Gaming, VoIP & Web Suite**: **STUN RFC 5389/5780 Gaming NAT Classifier** (Open / Cone / Strict Symmetric), **ITU-T G.107 E-Model VoIP MOS (`1.0–4.5`) & 50-Packet Burst Stress Tester** (P50/P95/P99 & burst loss chart), **HTTP/HTTPS Timing Waterfall (`DNS→TCP→TLS→TTFB→Transfer` + HTTP/3 Alt-Svc)**, **NTPv4 (RFC 5905) Stratum & Clock Drift Analyzer**, **BGP / ASN & RPKI ROA Inspector**, and **IPv6 Dual-Stack CIDR, Modified EUI-64 & TCP BDP / Window Scale Calculator**.
   - **LAN & WAN Pro Tools**: **LAN Subnet Scanner + Intruder Watchlist**, **Continuous Host Uptime Watcher**, **Bufferbloat (`A+`–`F`) & WAN Speed Test**, **Local LAN Mini-iPerf (Client & Server)**, **Visual Traceroute**, **Path MTU Discovery**, **SSL/TLS & HTTP Header Inspector**, **CGNAT/Double-NAT/IPv6 Audit**, **Router Vulnerability & UPnP Auditor**, **TCP Port Scanner**, **mDNS/SSDP Browser**, **Ping/Jitter**, **Wake-on-LAN**, **IPv4 CIDR**, **Public IP**, and **RDAP/WHOIS**.

3. **5G NR (SA/NSA), Tower Congestion, NTN Satellite, Dual-SIM & Antenna Alignment Suite**
   - **5G/LTE Tower Congestion & PRB Load Estimator** (RSRP–RSRQ–SINR decoupling), **5G SA/NSA Stability & Handoff Ping-Pong Analyzer**, **Satellite / Direct-to-Cell NTN Indicator** (Android 15+ API + Rel-17 signatures), **COST-231 Hata Outdoor Propagation Calculator**, and **Dual-SIM Simultaneous Carrier Comparison & Data SIM Recommender**.
   - Deep **Dual-SIM** radio telemetry, **3GPP CA Peak PHY Estimator**, **Directional Antenna Alignment Studio** (live compass + Peak-Hold + Geiger audio), **Offline RF Calculator** (`eNB/gNB ↔ Cell ID`, `ARFCN ↔ MHz`, FSPL & 1st Fresnel), **4-Tier Cell Tower Location Engine**, and **Interactive OpenStreetMap** with **60° Sector Cones**, **RSRP Dots**, and **OLED Dark Map**.

4. **Before/After Optimization Snapshots, Homelab Webhook, Drive-Testing & 8 Export Formats**
   - **Room v3 Before/After Baseline Snapshots & Delta Comparator** (`Δ dB`, `Δ ms`, `Δ Mbps`, `Δ Score`), **LAN Device Inventory CSV**, strictly opt-in **Homelab / Home Assistant JSON Webhook Pusher**, Foreground Drive-Test logger, **Live OLED Home Screen Widget**, **Floating RF HUD**, Quick Settings Tile, and exports to **CSV**, **JSON**, **GeoJSON**, **KML**, **WiGLE v1.4 CSV**, **LAN CSV**, **Homelab JSON**, **Heatmap PNG**, and **Markdown Diagnostic Report**.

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

### Galvenās iespējas (66 integrētas funkcijas — v1.0 bāzes 24 + v2.0 Pro 20 + v3.0 Ultra 22)

1. **1 klikšķa Auto tīkla optimizētājs un Wi-Fi 6E/7 spektra, ētera noslodzes un siltumkaršu analizators**
   - **Auto tīkla optimizētājs** sākuma ekrānā: pilna steka audits (Wi-Fi, Sticky-Client, vārteja, DNSSEC/pārtveršana, STUN NAT un torņa noslodze) ar `0–100` vērtējumu un prioritizētu uzlabojumu plānu.
   - **802.11e QBSS / BSS Load IE 11** ētera noslodze `%` un klientu skaits, **Sticky-Client un joslu virzīšanas optimizētājs** (CCI pret ACI), **6 GHz PSC un maršrutētāja regulēšanas padomnieks**, **Android Wi-Fi zemas aiztures bloķēšana (`WIFI_MODE_FULL_LOW_LATENCY`) ar A/B Jitter testu**, un **802.11mc Wi-Fi RTT attāluma mērītājs + ITU-R P.1238 sienu signāla kalkulators**.
   - Reāllaika Wi-Fi karte, **2.4 / 5 / 6 GHz kanālu spektra grafiks**, **telpu plāna Wi-Fi siltumkarte (IDW + PNG)**, **Geigera skaņas meklētājs**, **802.11k/v/r/PMF/MLO dekoders**, **Evil-Twin audits** un **bezsaistes Wi-Fi QR ģenerators**.

2. **Ultra DNS, spēļu, tīmekļa, transporta un LAN drošības rīkkopa (bez Root)**
   - **DNS Pro**: **10 ierakstu DNS inspektors (`dig`: A/AAAA/MX/TXT/NS/CNAME/SOA/SRV/CAA/PTR)** ar TCP rezervi, **Šifrētā DNS sacensība (UDP :53 pret DoT :853 un DoH :443)**, **DNS pārtveršanas, DNSSEC un noplūdes audits**, un **domēna e-pasta drošības audits (`SPF` / `DMARC` / `CAA`)**.
   - **Spēļu, VoIP un tīmekļa diagnostika**: **STUN RFC 5780 spēļu NAT klasifikators** (Open / Cone / Symmetric), **ITU-T G.107 VoIP MOS un 50 pakešu stresa tests** (P50/P95/P99), **HTTP/HTTPS laika ūdenskritums (`DNS→TCP→TLS→TTFB→Pārsūtīšana` + HTTP/3)**, **NTPv4 pulksteņa nobīdes analizators**, **BGP / ASN un RPKI ROA inspektors**, un **IPv6 CIDR, EUI-64 un TCP BDP kalkulators**.
   - **LAN/WAN rīki**: **LAN skeneris ar svešu ierīču (Intruder) brīdinājumiem**, **Host Watcher**, **Bufferbloat (`A+`–`F`) un WAN/LAN Mini-iPerf**, **Traceroute**, **Path MTU**, **SSL/TLS**, **CGNAT**, **maršrutētāja ievainojamību audits**, **TCP portu skeneris**, **mDNS/UPnP**, **Ping/Jitter**, **Wake-on-LAN**, **IPv4 CIDR** un **RDAP/WHOIS**.

3. **5G NR / LTE torņu karte, noslodze, satelīta NTN, Dual-SIM un antenas regulēšana**
   - **Torņa noslodzes un PRB novērtējums (RSRP–RSRQ–SINR)**, **5G SA/NSA stabilitātes un Ping-Pong analizators**, **satelīta NTN indikators** (Android 15+ un Rel-17), **COST-231 Hata āra modelis** un **Dual-SIM vienlaicīgs operatoru salīdzinājums**.
   - **Dual-SIM** radio telemetrija, **3GPP CA maks. PHY novērtējums**, **virzienantenas regulēšanas studija**, **RF kalkulators**, **4 līmeņu torņu lokācijas dzinējs** un **OpenStreetMap karte** ar **60° sektora konusiem**, **RSRP punktiem** un **tumšo OLED karti**.

4. **Pirms/Pēc momentuzņēmumi, Homelab Webhook, Drive-Test un 8 eksporta formāti**
   - **Room v3 Pirms/Pēc optimizācijas momentuzņēmumi un starpības salīdzinātājs**, **LAN ierīču inventāra CSV**, **Homelab / Home Assistant JSON Webhook nosūtītājs**, Drive-Test sesijas, **sākuma ekrāna RF logrīks**, **peldošais RF HUD**, Quick Settings flīze un eksports uz **CSV**, **JSON**, **GeoJSON**, **KML**, **WiGLE v1.4 CSV**, **LAN CSV**, **Homelab JSON**, **Heatmap PNG** un **Markdown atskaiti**.

### Tiešā APK lejupielāde (bez Android Studio)

Lejupielādē gatavu `.apk` pa tiešo Android telefonā sadaļā **[GitHub Releases](https://github.com/viktors1982/WiCellLog/releases/latest)** *(spied uz `WiCellLog-v*-debug.apk` pie **Assets**)*.
