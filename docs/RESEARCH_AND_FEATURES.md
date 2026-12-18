# WiCellLog v2.0 — Market Research, Paid Competitor Benchmark, All 44 Integrated Features & Cell Tower Geolocation Architecture

This document records the market research, Reddit/forum pain-point analysis, and architectural blueprint behind **WiCellLog v2.0** (Android Wi-Fi 6E/7 Site-Survey & Spectrum Analyzer, Pro LAN/Security Toolkit, and 5G/LTE Cellular Tower & Antenna Alignment Suite).

---

## 1. Industry Trends (2025–2026)

1. **Wi-Fi 6E & Wi-Fi 7 (802.11be) Spectrum Complexity**
   - Mainstream routers now operate across **2.4 GHz, 5 GHz, and 6 GHz** bands with ultra-wide **160 MHz and 320 MHz** channels and Multi-Link Operation (MLO). Legacy 2.4/5 GHz-only analyzers miss 6 GHz PSC channels and ultra-wide overlap.
2. **5G NR Standalone (SA) vs. Non-Standalone (NSA EN-DC)**
   - Carriers are migrating from LTE-anchored 5G NSA to pure 5G SA cores (`n78`, `n77`, `n28`, `n1`, `n258`). Field users need explicit SA vs. NSA differentiation, 3GPP EARFCN/NR-ARFCN frequency decoding, and neighbor/secondary carrier visibility.
3. **Router vs. WAN Bottleneck Isolation**
   - Users increasingly need to know *why* video calls or gaming lag: local Wi-Fi interference (`device ↔ router`) versus ISP/cellular backhaul (`router ↔ WAN`).
4. **Post-MLS Open Cell Tower Geolocation & Keyless Maps**
   - Following Mozilla Location Services (MLS) retirement, **BeaconDB** emerged as the open, privacy-friendly Ichnaea-compatible cell geolocation backend without mandatory API keys, complemented by **OpenCelliD** offline country CSV dumps and **osmdroid / OpenStreetMap** keyless mapping.
5. **Android 10–16 Hardening & Non-Root LAN Discovery**
   - Android blocks `/proc/net/arp` on Android 10+ and throttles foreground Wi-Fi scans to 4 scans per 2 minutes. Modern non-root LAN scanners combine parallel ICMP + TCP connect probes, reverse DNS, **mDNS/Bonjour (`NsdManager`)**, **SSDP/UPnP multicast**, and bundled offline **IEEE OUI** vendor databases.
6. **OLED-First UX & Persistent Ecosystem Surfaces**
   - Modern Android 15/16/17 power users expect **Material 3 / Material You**, **OLED Pure Black (`#000000`)**, **Floating RF HUD overlays**, **Quick Settings Tiles**, and zero-ad local-first tools.

---

## 2. User Complaints & Requirements Analysis

Analysis of recurring user reviews and community feedback across **NetMonster**, **Network Cell Info**, **WiFiman**, and **Fing**:

| Existing App | What Users Praise | Recurring User Complaints | How WiCellLog Solves It |
|---|---|---|---|
| **NetMonster** | Clean UI, accurate 5G SA/NSA & CA stats | Missing persistent **Floating RF HUD** overlay while multitasking; confusion over OS API throttling | Built-in draggable / click-through **Floating RF HUD** (`5G n78 -84dBm • Wi-Fi -51dBm`) + Quick Settings tile |
| **Network Cell Info** | Deep raw gauges & Dual-SIM metrics | **Cluttered UI**, unreliable/blank map tabs, intrusive ads & upsells | Modular 5-tab Material 3 + OLED Pure Black layout, resilient **4-tier Tower Map** (`osmdroid`), 0 ads |
| **WiFiman** | Free, ad-free, sleek modern design | Weak cellular tower mapping/logging; advanced features locked to **UniFi** hardware | Unified Wi-Fi + deep 5G/LTE Cellular + **vendor-agnostic** LAN & RF diagnostics |
| **Fing** | Great LAN device discovery & port scan | Aggressive **monthly subscriptions/paywalls**, privacy & cloud-account concerns | **100% free**, zero subscriptions, zero accounts, local-first SQLite |
| **All Android 10–16 Scanners** | — | Users blame apps for "stuck Wi-Fi scans" or "missing MACs" due to Android OS limits | Transparent **Android 4-scans/2-min quota indicator** + multi-protocol non-root LAN discovery (ICMP + TCP + mDNS + SSDP) |

---

## 3. All 44 Integrated Features (v1.0 Base 24 + v2.0 Pro Boost 20)

### Wi-Fi Analyzer & Spectrum (1–7)
1. **Live Connected Wi-Fi Telemetry Card** — SSID, BSSID, RSSI (dBm), Tx/Rx link speeds, Wi-Fi 4/5/6/6E/7 standard, band, channel, width (`20–320 MHz`), IPv4/IPv6, gateway, subnet mask, DNS, OUI vendor, `0–100` score & `A+`–`D` grade (`WifiAnalyzerEngine`, `LiveDashboardScreen`).
2. **Real-Time 2.4 / 5 / 6 GHz Channel Spectrum Graph** — Custom Compose Canvas RF lobes displaying center frequency, channel width up to `320 MHz`, RSSI height, and SSID labels (`WifiSpectrumGraph`).
3. **Channel Congestion Scorer & Best-Channel Recommender** — Co-channel & adjacent-channel RF overlap scoring (`0–100`) with top recommended channels per band (`WifiSpectrumAnalyzer.scoreChannels`).
4. **Access Point Directory + Bundled Offline OUI Vendor DB** — Searchable & band-filterable AP list identifying 120+ router/AP/IoT vendors (MikroTik, Ubiquiti, TP-Link, ASUS, Teltonika, FRITZ!Box, Espressif, etc.) + randomized MAC detection + OS scan quota timer (`OuiVendorLookup`, `WifiAnalyzerScreen`).
5. **Wi-Fi Security & Rogue / Evil-Twin AP Auditor** — Audits `WPA3-SAE`, `OWE`, `WPA2/WPA3`, `WPA2`, `WPA`, `WEP`, `Open`, `WPS`, and flags mixed-encryption / multi-vendor same-SSID **Evil Twin** threats (`WifiSpectrumAnalyzer.auditSecurity`).
6. **Wi-Fi Dead-Zone Walk-Test & Room Mapper** — Live signal meter + room/spot snapshot logger to compare dBm and link speed across rooms (`WifiAnalyzerScreen` Walk Test tab).
7. **Hidden SSID & Multi-AP Mesh Group Detector** — Identifies hidden networks, groups multi-node Mesh SSIDs, and logs live BSSID roaming events (`WifiSpectrumAnalyzer`, `WiCellRepository`).

### Non-Root LAN & Network Diagnostic Toolkit (8–15)
8. **Non-Root LAN Subnet Device Scanner** — Concurrent coroutine sweep (ICMP + multi-port TCP connect + reverse DNS + Android <10 `/proc/net/arp` fallback + device-type classification), safely capped to `/24` (`LanScannerEngine`).
9. **TCP Port Scanner & Service Banner Grabber** — Concurrent TCP connect scanner with 4 presets (**Top 25 Common**, **Web & Admin**, **Smart Home & IoT**, **Ports 1–1024**) + custom port ranges (`22, 80, 8000-8090`), service names, per-port latency, and HTTP/SSH banner grabbing (`NetworkDiagnosticsEngine`, `NetworkPortCatalog`).
10. **mDNS / Bonjour & SSDP / UPnP Service Browser** — Live local discovery of `.local` services (`NsdManager`) + multicast SSDP `M-SEARCH` (`239.255.255.250:1900`) with managed `MulticastLock` (`LanScannerEngine.discoverLocalServices`).
11. **Ping, RFC-3550 Jitter & Packet Loss Monitor** — Live latency sparkline with ICMP + TCP fallback, Min/Avg/Max RTT, jitter, loss %, and stability grade (`NetworkDiagnosticsEngine.pingOnce`, `NetworkPortCatalog.computePingStats`).
12. **UDP Wire-Level DNS Lookup & Resolver Benchmark** — Benchmarks System DNS vs. Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, and AdGuard `94.140.14.14` with real UDP port-53 A-record packets (`NetworkDiagnosticsEngine.benchmarkDnsResolvers`).
13. **Wake-on-LAN (WoL) Magic Packet Sender** — Validates MACs, broadcasts 102-byte `6×0xFF + 16×MAC` UDP packets, and stores saved targets in Room SQLite (`NetworkPortCatalog.buildWolMagicPacket`, `WolTargetEntity`).
14. **IPv4 CIDR / Subnet Calculator & On-Demand Public IP** — Full offline IPv4 subnetting (network, broadcast, mask, wildcard, usable range, host count) + strictly opt-in Public IP / ISP check (`SubnetCidrCalculator`, `NetworkDiagnosticsEngine.fetchPublicIpInfo`).
15. **Live Throughput Monitor & Local-vs-WAN Lag Isolator** — Real-time `TrafficStats` Rx/Tx kbps readout + automated Gateway-vs-WAN RTT test diagnosing Wi-Fi interference vs. ISP lag (`NetworkDiagnosticsEngine.diagnoseLocalVsWanBottleneck`).

### Cellular Radio & Cell Tower Geolocation + Map (16–20)
16. **Deep 5G NR (SA/NSA), 4G LTE, 3G & 2G Radio Telemetry (Dual-SIM)** — Serving cell generation, operator, MCC/MNC, TAC/LAC, CI/NCI, eNB/gNB + Sector ID, PCI/PSC, RSRP, RSRQ, SINR, CQI, Bandwidth, Timing Advance, and full 3GPP EARFCN/NR-ARFCN/UARFCN/ARFCN band & MHz decoding (`CellularAnalyzerEngine`, `RfFrequencyDecoder`).
17. **Neighbor Cells & Secondary Carrier Monitor** — Lists all modem-reported neighbor cells with band, PCI, ARFCN, RSRP/RSRQ, and relative `Δ dB` vs. serving cell (`CellMapScreen`).
18. **4-Tier Cell Tower Location Engine** — Resolves physical tower coordinates via (1) Local Room DB / imported OpenCelliD CSV, (2) BeaconDB keyless API, (3) optional OpenCelliD REST API, and (4) On-device RF signal-weighted centroid triangulation (`CellTowerLookupService`, `CellTowerTriangulator`).
19. **Interactive OpenStreetMap Cell Tower & Coverage Map (`osmdroid`)** — Keyless OSM pan/zoom map rendering device GPS, serving tower pin & range circle, serving link polyline, Timing Advance distance ring, cached neighbor towers, color-coded RSRP drive-test track, and a live **Azimuth Bearing Compass HUD** (`CellMapScreen`).
20. **RF Handoff, Generation Switch, Wi-Fi Roam & Low-Signal Event Logger** — Automatically logs cell handoffs, 5G↔4G switches, Wi-Fi BSSID roams, and configurable low-signal threshold alerts with 60s cooldown (`WiCellRepository`, `RfMonitorService`).

### Background Drive-Testing, Surfaces & Exports (21–24)
21. **Foreground Drive-Test Logger (`LifecycleService` + Room SQLite + WorkManager)** — Android 14–16 compliant `location|specialUse` foreground service recording named Drive-Test sessions with automatic retention cleanup (`RfMonitorService`, `WiCellDatabase`, `RetentionWorker`).
22. **Floating RF HUD Overlay & Quick Settings Tile** — Translucent always-on-top live RF overlay (draggable or click-through) + Android QS Tile to toggle logging from anywhere (`FloatingRfHudOverlay`, `WiCellTileService`).
23. **Multi-Format Exports: CSV, JSON, GeoJSON & Google Earth KML** — Exports logged RF telemetry and mapped towers with color-coded RSRP pins and track polylines via `FileProvider` (`RfDataExporter`, `LogsScreen`).
24. **Bilingual UI (English + Latvian), OLED Pure Black Theme & 3-Step Onboarding** — Full English and Latvian localization (`AppLocaleManager`), System/Dark/OLED Pure Black/Light themes, and privacy-first onboarding (`SettingsScreen`, `OnboardingSheet`).

---

## 3B. v2.0 Pro Boost — 20 Additional Paid-Tier & Reddit/Forum-Requested Features (#25–#44)

Deep research across **NetSpot Pro**, **Fing Premium**, **PingTools Pro**, **Network Cell Info Pro**, **nPerf Premium**, **WiGLE**, **Waveform Bufferbloat**, and power-user threads on **r/HomeNetworking**, **r/homelab**, **r/cellmapper**, **r/tmobileisp**, and **r/Android** identified 20 high-value features that competitors paywall or leave fragmented across separate apps/Termux scripts:

### Wi-Fi Pro Site Survey, Roaming & Acoustic RF Tools (25–29)
25. **Interactive Floor Plan Wi-Fi Heatmap & PNG Exporter** *(NetSpot Pro / WiFi Heatmap Pro paid tier)* — Import any blueprint/photo (or use built-in survey grid), tap while walking to drop live RSSI pins, render real-time **Inverse-Distance-Weighted (IDW)** thermal coverage maps with adjustable opacity, undo/clear, and 1-tap PNG image export (`WifiHeatmapInterpolator`, `FloorPlanHeatmapCanvas`, `WifiProTabs`).
26. **Geiger-Counter Acoustic RF Signal Finder** *(r/tmobileisp & Signal Finder paid apps)* — Real-time synthesized `AudioTrack` Hann-windowed sine clicks whose pitch (`380–1380 Hz`) and cadence (`1–8 Hz`) rise with signal strength for hands-free Wi-Fi AP hunting (any BSSID) and outdoor 5G/LTE antenna aiming (`RfGeigerMath`, `RfGeigerAudioEngine`).
27. **802.11k / 802.11v / 802.11r Fast-Roaming, PMF (802.11w), Wi-Fi 7 MLO & 5 GHz DFS Radar Auditor** *(r/HomeNetworking mesh roaming diagnostics)* — Parses raw 802.11 Beacon Information Elements (`MDIE 54`, `RM 70`, `ExtCaps 127 bit 19`, `RSN 48`), flags Wi-Fi 7 MLO affiliated links, and labels 5 GHz DFS radar-sharing channels (`52–64`, `100–144`) (`WifiIeDecoder`, `WifiAnalyzerEngine`).
28. **Multi-AP Wi-Fi Signal Time-Series History Chart** *(WiFi Analyzer Pro / Analiti Pro)* — Plots rolling RSSI time-series curves across up to 8 strongest APs with per-AP Min / Avg / Max stability metrics (`WifiMultiApTimeChart`, `WifiTimeGraphTab`).
29. **100% Offline Wi-Fi QR Code Generator** *(Pure-Kotlin ISO/IEC 18004 V1–V10 Level M + GF(256) Reed-Solomon)* — Generates scannable Android/iOS `WIFI:T:...;S:...;P:...;;` QR codes with proper field escaping directly on Canvas without third-party barcode libraries or cloud access (`QrCodeEncoder`, `QrCodeCanvas`).

### Paid Network Security, Monitoring & Homelab Toolkit (30–38)
30. **LAN Intruder Detector & Trusted Device Watchlist** *(Fing Premium #1 paid feature)* — Room SQLite (`known_lan_devices`) tracks seen LAN devices across scans, flags unknown **NEW** devices with Intruder Alerts (`LAN_INTRUDER` event), and supports 1-tap **Trust/Untrust** & **Custom Device Nicknames** (`WiCellRepository.reconcileLanScanWithWatchlist`, `KnownLanDeviceEntity`).
31. **Continuous Host / Server Uptime Watcher** *(PingTools Pro Watcher)* — Room-persisted (`watched_hosts`) watchlist for routers, Home Assistant, NAS, or VPN endpoints with ICMP/TCP port health checks, auto-polling loop, live **Uptime %**, RTT, UP/DOWN badges, and downtime/recovery event logging (`HostWatcherTab`, `WatchedHostEntity`).
32. **Bufferbloat Grade (`A+`–`F`) & Multi-Stream WAN Speed Test** *(Waveform Bufferbloat + nPerf Premium + r/tmobileisp #1 request)* — 3-phase on-demand test measuring Unloaded Baseline RTT, multi-stream Download Mbps + Concurrent Loaded Latency (`+Δ ms`), and multi-stream Upload Mbps + Concurrent Loaded Latency (`+Δ ms`) graded on the Waveform `A+`–`F` scale (`ProNetworkDiagnosticsEngine.runBufferbloatSpeedTest`, `ProDiagnosticsParser.gradeBufferbloat`).
33. **Visual Hop-by-Hop Traceroute (Non-Root ICMP TTL Explorer)** *(PingTools Pro / Network Analyzer Pro)* — Non-root `/system/bin/ping -c 1 -t <ttl>` path discovery with IPv4/IPv6 hop parser, reverse DNS PTR, RFC 1918 / RFC 6598 CGNAT tagging, and per-hop visual latency bars (`ProNetworkDiagnosticsEngine.runTraceroute`, `TraceAndMtuTab`).
34. **SSL / TLS Certificate, Cipher Suite & HTTP Security Header Inspector** *(r/homelab OpenSSL replacement)* — SNI-enabled `SSLSocket` handshake inspecting TLS `1.3/1.2`, cipher suite, X.509 Subject/Issuer/SANs, SHA-256 fingerprint, days-until-expiry alerts, and `HSTS` / `CSP` / `X-Frame-Options` headers with `0–100` score (`ProNetworkDiagnosticsEngine.inspectTlsAndHttp`).
35. **CGNAT / Double-NAT / IPv6 Readiness / Private DNS & Captive Portal Auditor** *(r/tmobileisp & r/Starlink troubleshooting)* — Checks `NetworkCapabilities` (validated, captive portal, metered, VPN), Android Private DNS (`DoT`), live IPv6 reachability, RFC 6598 CGNAT (`100.64.0.0/10`), and multi-hop Double-NAT (`ProNetworkDiagnosticsEngine.runNatConnectivityAudit`).
36. **Path MTU Discovery (PMTUD) & Fragmentation Binary Search** *(WireGuard / PPPoE / VPN troubleshooting)* — Non-root binary search (`-M do -s <payload>`) pinpointing exact max non-fragmenting IPv4 MTU (`1500` Ethernet / `1492` PPPoE / `1420` WireGuard / `1280` min) with probe step history (`ProNetworkDiagnosticsEngine.discoverPathMtu`).
37. **Router Vulnerability & UPnP Exposed Port Auditor** *(Fing Premium Security Check)* — Audits local gateway router for exposed Telnet (`23`), FTP (`21`), HTTP-only admin (`80`), SMB (`445`), SNMP (`161`), UPnP (`1900/5000/49152`), ISP TR-069 (`7547`), MikroTik WinBox (`8291`), weak Wi-Fi encryption, and WPS with `0–100` grade (`ProNetworkDiagnosticsEngine.auditRouterSecurity`).
38. **Local LAN TCP Throughput Benchmark (Mini-iPerf Client & Server)** *(PingTools Pro / WiFiman / Analiti Pro)* — Isolates pure local Wi-Fi ↔ LAN bandwidth using 1–4 parallel TCP streams (Client & Server modes on port `5201`, also compatible with `nc -l -p 5201 > /dev/null`) (`ProNetworkDiagnosticsEngine.runLanThroughputClient`, `runLanThroughputServer`).

### 5G / LTE RF Engineering & Antenna Alignment Suite (39–42)
39. **5G / LTE Directional Antenna Alignment Studio** *(r/tmobileisp & Waveform FWA #1 request)* — Live fused magnetic compass (`DeviceCompassProvider`), tower target vector + Left/Right turn guidance, automatic **Peak-Hold RSRP / SINR & Best Azimuth**, and integrated Geiger audio (`CellAlignAndRfTab`, `AntennaAlignmentCompass`).
40. **3GPP Carrier Aggregation Peak PHY Estimator & Real-World Activity Readiness** *(nPerf Premium / NetMonster)* — Computes theoretical DL peak Mbps from band, bandwidth, `2×2`/`4×4` MIMO, CQI/SINR modulation (`QPSK`–`256QAM`), and candidate neighbor CA bands, plus Live Dashboard readiness badges for **4K Streaming**, **Online Gaming**, **Video Calls**, and **VoIP** (`RfEngineeringCalculator`).
41. **Cell Tower Sector Cone Beam, RSRP Coverage Dots & OLED Dark Map Layers** *(CellMapper / Network Cell Info Pro paid map layers)* — Toggleable 60° directional **Sector Cone** polygon overlay (`CellTowerTriangulator.buildSectorConePolygon`), color-coded **RSRP Footprint Dots**, and glare-free **OLED Dark Map** tile filter on OpenStreetMap (`CellMapScreen`).
42. **Offline RF Engineering Calculator Suite** *(Telecom / WISP daily toolkit)* — Bidirectional 3GPP **LTE ECI ↔ eNB+Sector** & **5G NR NCI ↔ gNB+Local Cell**, **EARFCN / NR-ARFCN ↔ MHz**, and **Free-Space Path Loss (FSPL) & 1st Fresnel Zone Radius** calculator (`RfEngineeringCalculator`, `CellAlignAndRfTab`).

### Ecosystem Surfaces, Wardriving & Pro Reporting (43–44)
43. **Live OLED Home Screen RF Telemetry Widget** *(Network Cell Info Pro / Reddit #1 Android widget request)* — Native `AppWidgetProvider` displaying live 5G/LTE Generation, Band, RSRP/SINR & Wi-Fi SSID/Band/Ch/RSSI with 1-tap refresh (`WiCellHomeWidgetProvider`).
44. **WiGLE v1.4 Wardriving CSV Exporter, Keyless RDAP/WHOIS Inspector & Shareable Diagnostic Report** *(WiGLE + PingTools Pro + NetSpot reporting)* — Exports Wi-Fi & Cellular observations in standard `WigleWifi-1.4` CSV, runs keyless RDAP domain/IP lookups (`https://rdap.org/`), and generates a 1-tap Markdown support report ready for Reddit or ISP tickets (`RfDataExporter.exportWigleCsv`, `ProNetworkDiagnosticsEngine.lookupRdap`, `ProDiagnosticsParser.buildDiagnosticReportMarkdown`).

---

## 4. Cell Tower Geolocation Architecture (4-Tier Resolution)

```text
Serving Cell (MCC, MNC, TAC/LAC, CI/NCI, RSRP, Timing Advance)
   │
   ├── Tier 1: Local SQLite (`cell_towers`) + Offline Imported OpenCelliD CSV (0 ms, 100% offline)
   │
   ├── Tier 2: BeaconDB Keyless API (`POST https://api.beacondb.net/v1/geolocate`) [toggleable]
   │
   ├── Tier 3: Optional OpenCelliD REST API (`GET https://opencellid.org/cell/get`) [user key]
   │
   └── Tier 4: On-Device RF Signal-Weighted Centroid + 3GPP Timing Advance Distance Ring
               - Records `(lat, lon, RSRP, TA)` in `tower_observations` while walking/driving
               - Computes linear-power-weighted centroid `Σ(pos · 10^((dBm+140)/15)) / Σ(w)`
               - Draws Timing Advance propagation circle (`LTE/5G NSA: 78.12m/TA`, `GSM: 553.85m/TA`, `5G NR SA API 34+: 299.79m/µs`)
```
