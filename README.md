# WiCellLog v4.0 — Android Wi-Fi 6E/7 Site Survey & RF Optimizer, Zero-Trust LAN/IoT/BLE Security Suite & 5G/LTE Cellular Forensics

**94 Integrated Features • 802.11ax/be BSS Color, TWT, EHT 320 MHz/4096-QAM & Country IE • 75-Pt Enterprise Wi-Fi Security Matrix • Public Wi-Fi Zero-Trust MITM / Captive Portal / SSL-Strip Detector • Wi-Fi MCS/SNR/EIRP & Multi-AP Planner • UPnP IGD SOAP Port-Forward Enumerator • Hidden IP Camera / ONVIF / RTSP Detector • Deep IoT/OT Auditor (MQTT/SNMP/ADB/Modbus/NetBIOS/SMBv1) & 20-Signature Offline CVE/KEV Matcher • Gateway Drift / ARP Watchdog • Deep TLS 1.0–1.3 / CT / OCSP & Domain MTA-STS/BIMI/DANE • RFC 9657 RPM Responsiveness • IPv6 Happy Eyeballs Race • HTTP/3 QUIC Probe • OpenWrt CAKE SQM, WireGuard MTU & VLAN Planners • 5G/LTE PCI Mod-3/6/30 & Pilot Pollution • Cellular 2G Downgrade Heuristic Monitor • Antenna Downtilt • Android Device Hardening (User CAs/Patch/Proxy) • BLE Anti-Tracker (AirTag/SmartTag/Tile) • Room v4 Persistent Security Audit History & Trend Chart**

[English](#english) · [Latviešu](#latviešu) · [Download APK (Releases)](https://github.com/viktors1982/WiCellLog/releases/latest) · [Research & All 94 Features](docs/RESEARCH_AND_FEATURES.md) · [Privacy Policy](PRIVACY.md)

> Native Android application built with **Kotlin 2.0**, **Jetpack Compose (Material 3 + OLED Pure Black `#000000`)**, **Room SQLite v4 (`exportSchema = true`, verified `v1 → v2 → v3 → v4` migrations)**, **DataStore**, **WorkManager**, **osmdroid (OpenStreetMap, zero API keys)**, and a **Live Home Screen Widget**. Targets **Android 16 (`compileSdk / targetSdk 36`)** and supports **Android 8.0+ (API 26+)** with zero ads, zero subscriptions, English default UI, and full **Latvian (`lv`)** localization.

---

## English

### Highlights (94 Integrated Features — v1.0 Base 24 + v2.0 Pro 20 + v3.0 Ultra 22 + v4.0 Apex 28)

1. **Wi-Fi 6E/7 Beacon Intelligence, RF Lab, Site-Survey & Zero-Trust Wi-Fi Security**
   - **802.11ax / Wi-Fi 7 Extended Beacon Decoder** (`BSS Color 1–63`, `TWT Responder`, `EHT 320 MHz / 4096-QAM`, `Country IE`, `PMF Required MFPR vs MFPC`, `TKIP/WEP` purge & `Vendor OUI IE` surface), **BSS Color Collision & Spatial Reuse Optimizer**, **Wi-Fi 4–7 MCS / SNR / Spatial Streams / EIRP Link-Budget Calculator**, and **Multi-AP Enterprise Channel & TX-Power Roaming Planner**.
   - **75-Point Enterprise Wi-Fi Hardening Matrix** (WPA3-Strict vs Transition downgrade & deauth resilience), **Public Wi-Fi Zero-Trust MITM / Captive Portal / SSL-Stripping / TLS-Proxy Live Detector**, and **MAC Privacy Randomization (LAA bit) & Scan Throttling Auditor**.
   - **1-Tap Auto Network Optimizer**, **802.11e QBSS Airtime Load**, **Sticky-Client & Band-Steering (CCI vs ACI)**, **Low-Latency Wi-Fi Lock & A/B Jitter Bench**, **802.11mc RTT & ITU-R P.1238 Multi-Wall Planner**, **2.4/5/6 GHz Spectrum Graph**, **Floor Plan Wi-Fi Heatmap (IDW + PNG)**, **Geiger Audio Finder**, and **Offline Wi-Fi QR Generator**.

2. **Zero-Trust LAN, UPnP IGD, IoT/OT, Hidden Camera, BLE & Deep Web/Transport Toolkit (Non-Root)**
   - **UPnP IGD Active SOAP Port-Forward Enumerator** (`GetExternalIPAddress` & `GetGenericPortMappingEntry`), **Hidden IP Camera / ONVIF WS-Discovery (`:3702`) & RTSP (`:554/:8554`) Detector**, **Deep IoT/OT Protocol Auditor** (`MQTT :1883` anonymous broker, `SNMPv2c :161`, `ADB Wi-Fi :5555`, `Modbus :502`, `NetBIOS :137`, `SMBv1 :445`), **Offline 20-Signature CVE / CISA-KEV Banner Correlator**, **Room v4 Gateway Identity Drift / ARP Watchdog**, and **LAN Client Isolation Tester**.
   - **Android Device & Network Hardening Auditor** (patch age, user-installed MITM root CAs, system proxy, Private DNS, VPN, ADB, MAC privacy) and **Opt-In Non-Root BLE Anti-Tracker Scanner** (Apple AirTag/Find My, Samsung SmartTag, Tile, Google Find My, Chipolo, Flipper Zero + 2.4 GHz coexistence impact).
   - **Deep TLS 1.0–1.3 Downgrade, PFS, Cert-Chain, CT SCT & OCSP Inspector**, **Domain Deep Security (`MTA-STS`, `BIMI`, `TLSA/DANE`, `security.txt`, HSTS Preload)**, **10-Record DNS (`dig`)**, **DoH/DoT Race**, **DNS Hijack/DNSSEC Auditor**, **SPF/DMARC/CAA**, **LAN Intruder Watchlist**, **Host Uptime Watcher**, **TCP Port Scanner**, **mDNS/SSDP**, **Wake-on-LAN**, and **RDAP/WHOIS**.

3. **Modern Transport Performance & Router/VPN Optimization Suite**
   - **IETF RFC 9657 Responsiveness (RPM Under Working Conditions)**, **IPv6 vs. IPv4 Happy Eyeballs (RFC 8305) Race**, **HTTP/3 QUIC (`UDP:443`) Version-Negotiation Probe**, **OpenWrt / MikroTik SQM (`CAKE` / `fq_codel`) Shaper Calculator**, **WireGuard / OpenVPN / IPsec Exact MTU & TCP MSS Optimizer**, and **RFC 1918 VLAN Segmentation Planner**.
   - Plus **Bufferbloat (`A+`–`F`) & WAN Speed Test**, **Local LAN Mini-iPerf**, **STUN RFC 5780 Gaming NAT**, **ITU-T G.107 VoIP MOS & 50-Pkt Burst**, **HTTP Timing Waterfall**, **NTP Clock Drift**, **BGP/ASN & RPKI**, **Traceroute**, **PMTUD**, and **IPv4/IPv6 CIDR & TCP BDP**.

4. **5G NR (SA/NSA) RF Forensics, Anomaly Heuristics, Congestion, Dual-SIM & Tower Map**
   - **5G/LTE PCI Exact / Mod-3 / Mod-6 / Mod-30 Reference-Signal Collision & Pilot Pollution Analyzer**, **Cellular 2G Downgrade & Cell-Site Simulator Heuristic Anomaly Monitor** (transparently bounded to non-root Android Telephony telemetry), **Directional Antenna Downtilt & Radio Horizon Calculator**, and **5G/LTE Thermal Link-Budget & Next-Modulation Gain Diagnostic**.
   - Plus **Tower Congestion & PRB Load Estimator**, **5G SA/NSA Ping-Pong Stability**, **Satellite NTN Indicator**, **COST-231 Hata Outdoor Model**, **Dual-SIM Carrier Comparison**, **Antenna Alignment Studio**, **4-Tier Cell Tower Geolocation**, and **Interactive OpenStreetMap** (with clipped `MapView`, 60° sector cones, RSRP dots & OLED Dark Map).

5. **Room v4 Security Audit History, Before/After Snapshots, Homelab Webhook & 10 Export Formats**
   - **Persistent Security Audit History & Score Trend Sparkline (Room v4 `MIGRATION_3_4`)** with **Security Audit JSON** and **Security Posture Markdown Report** exports, **Before/After Network Snapshots**, **Homelab / Home Assistant JSON Webhook**, Drive-Test FGS, **Home Widget**, **Floating RF HUD**, Quick Settings Tile, and exports to **CSV**, **JSON**, **GeoJSON**, **KML**, **WiGLE v1.4 CSV**, **LAN CSV**, **Heatmap PNG**, **Homelab JSON**, **Security JSON**, and **Markdown Reports**.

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

**WiCellLog v4.0** ir bezmaksas, privātumu cienoša natīva Android **Wi-Fi 6E/7, lokālā tīkla (LAN/IoT), Zero-Trust drošības, BLE izsekotāju un 5G/LTE mobilo tīklu analīzes, optimizācijas un torņu kartēšanas** aplikācija (Kotlin 2.0 + Jetpack Compose Material 3 + OLED Pure Black + Room SQLite v4 + OpenStreetMap). Noklusējuma valoda ir angļu, ar pilnu **latviešu** tulkojumu sadaļā *Iestatījumi*.

### Galvenās iespējas (94 integrētas funkcijas — v1.0 24 + v2.0 20 + v3.0 22 + v4.0 Apex 28)

1. **Wi-Fi 6E/7 bākas analīze, RF laboratorija un Zero-Trust Wi-Fi drošība**
   - **802.11ax / Wi-Fi 7 bākas IE dekoders** (`BSS Color`, `TWT`, `EHT 320 MHz / 4096-QAM`, valsts kods, `PMF Required`, `Vendor IE`), **BSS Color sadursmju optimizētājs**, **Wi-Fi 4–7 MCS / SNR / EIRP signāla budžets** un **Vairāku AP kanālu un Tx jaudas plānotājs**.
   - **75 punktu Uzņēmuma Wi-Fi drošības matrica** (WPA3 pazemināšanas un deauth riski), **Publiskā Wi-Fi Zero-Trust MITM / Captive Portal / SSL-Stripping / TLS starpnieka detektors** un **MAC privātuma randomizācijas audits**.
   - **Auto tīkla optimizētājs**, **QBSS ētera noslodze**, **Sticky-Client (CCI pret ACI)**, **Wi-Fi Low-Latency bloķēšana**, **802.11mc RTT un sienu modelis**, **telpu plāna siltumkarte (IDW + PNG)**, **Geigera skaņas meklētājs** un **bezsaistes Wi-Fi QR**.

2. **LAN, UPnP IGD, IoT/OT, slēpto kameru, BLE un dziļās drošības rīkkopa (bez Root)**
   - **UPnP IGD SOAP portu pāradresāciju audits**, **Slēpto IP kameru / ONVIF (`:3702`) un RTSP (`:554`) detektors**, **Dziļais IoT/OT protokolu audits** (`MQTT :1883`, `SNMPv2c :161`, `ADB Wi-Fi :5555`, `Modbus :502`, `NetBIOS :137`, `SMBv1 :445`), **20 parakstu bezsaistes CVE/KEV baneru korelators**, **Vārtejas identitātes / ARP sargs (Room v4)** un **LAN klientu izolācijas tests**.
   - **Android ierīces drošības audits** (ielāpa vecums, lietotāja instalētie MITM CA, proxy, Privātais DNS, VPN, ADB, MAC) un **BLE anti-izsekošanas skeneris** (AirTag, SmartTag, Tile, Google Find My, Chipolo, Flipper Zero + 2.4 GHz ietekme).
   - **Dziļais TLS 1.0–1.3 / PFS / ķēdes / CT / OCSP audits**, **Domēna dziļā drošība (`MTA-STS`, `BIMI`, `DANE/TLSA`, `security.txt`)**, **DNS Pro (`dig`, DoT/DoH, DNSSEC/pārtveršana, SPF/DMARC)**, **LAN Intruder sargs**, **Host Watcher**, portu skeneris un **RDAP/WHOIS**.

3. **Transporta veiktspēja un maršrutētāja / VPN optimizācija**
   - **IETF RFC 9657 atsaucība (RPM slodzē)**, **IPv6 pret IPv4 Happy Eyeballs (RFC 8305) sacensība**, **HTTP/3 QUIC (`UDP:443`) pārbaude**, **OpenWrt / MikroTik SQM (`CAKE`) kalkulators**, **WireGuard / OpenVPN / IPsec MTU un MSS optimizētājs** un **RFC 1918 VLAN segmentācijas plānotājs**.
   - Kā arī **Bufferbloat (`A+`–`F`)**, **LAN Mini-iPerf**, **STUN spēļu NAT**, **VoIP MOS un 50 pakešu stresa tests**, **HTTP laika ūdenskritums**, **NTP nobīde**, **BGP/RPKI**, **Traceroute**, **PMTUD** un **IPv4/IPv6 CIDR / TCP BDP**.

4. **5G NR / LTE RF ekspertīze, 2G pazemināšanas sargs, torņu noslodze un karte**
   - **5G/LTE PCI Mod-3 / Mod-6 / Mod-30 sadursmju un Pilot Pollution analizators**, **2G pazemināšanas un mobilā tīkla anomāliju sargs**, **Virzienantenas slīpuma un radio horizonta kalkulators**, **5G/LTE termiskā trokšņa un modulācijas rezerves diagnostika**, **torņa noslodze**, **satelīta NTN**, **COST-231 Hata**, **Dual-SIM salīdzinājums** un **OpenStreetMap karte**.

5. **Room v4 drošības auditu vēsture, Pirms/Pēc momentuzņēmumi un 10 eksporta formāti**
   - Saglabātā **Drošības auditu vēsture ar vērtējumu grafiku (`MIGRATION_3_4`)**, **Drošības JSON** un **Markdown drošības atskaite**, **Pirms/Pēc momentuzņēmumi**, **Homelab Webhook**, Drive-Test, **RF logrīks**, **Peldošais RF HUD** un eksports uz **CSV/JSON/GeoJSON/KML/WiGLE/LAN CSV/Heatmap PNG**.

### Tiešā APK lejupielāde (bez Android Studio)

Lejupielādē gatavu `.apk` pa tiešo Android telefonā sadaļā **[GitHub Releases](https://github.com/viktors1982/WiCellLog/releases/latest)** *(spied uz `WiCellLog-v*-debug.apk` pie **Assets**)*.
