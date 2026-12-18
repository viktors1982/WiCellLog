# WiCellLog v3.0 — Market Research, Competitor Benchmark, All 66 Integrated Features & Cell Tower Geolocation Architecture

This document records the market research, Reddit/forum pain-point analysis, academic RF/transport studies, and architectural blueprint behind **WiCellLog v3.0** (Android Wi-Fi 6E/7 Site-Survey & Spectrum Optimizer, Pro LAN/DNS/Gaming/Security Toolkit, and 5G/LTE Cellular Tower, Congestion & Antenna Alignment Suite).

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

## 3C. v3.0 Ultra Boost — 22 Additional Research-Backed Network Analysis & Optimization Features (#45–#66)

Additional 2025–2026 research across **r/HomeNetworking**, **r/homelab**, **r/networking**, **r/Ubiquiti**, **r/mikrotik**, **r/cellmapper**, **r/tmobileisp**, **r/Starlink**, **IEEE 802.11e/mc/ax/be**, **RFC 5389/5780/5905/7858/8484**, **ITU-T G.107**, **ITU-R P.1238-11**, **COST-231 Hata**, and **3GPP RSRP–RSRQ–SINR load-decoupling studies** identified **22 high-impact network analysis & concrete optimization features** elevating WiCellLog to **66 integrated features**:

### Enterprise Wi-Fi Airtime, Roaming Optimization & Propagation Lab (45–49)
45. **802.11e QBSS / BSS Load Airtime Utilization & Client Counter** *(IEEE 802.11 IE ID 11 — Ekahau / Acrylic Wi-Fi)* — Decodes raw 5-byte BSS Load IEs from Android `ScanResult.informationElements` to show live AP radio airtime busy % (`0–100%`), associated client station count, and remaining admission capacity (`WifiIeDecoder.parseQbssLoad`, `WifiAnalyzerEngine`).
46. **Sticky-Client, Band-Steering & CCI vs. ACI Interference Analyzer** *(r/HomeNetworking / r/Ubiquiti roaming diagnostics)* — Separates co-channel CSMA/CA contention (CCI) from destructive adjacent-channel overlap (ACI), detects sticky clients clinging to weak/congested APs when a stronger sibling BSSID exists, and flags 2.4 GHz → 5/6 GHz band-steering opportunities (`WifiOptimizerEngine.analyzeStickyClientAndInterference`).
47. **Android Native `WIFI_MODE_FULL_LOW_LATENCY` Lock Optimizer & A/B Jitter Benchmark** *(Android 10+ WLAN gaming/VoIP API)* — Acquires/releases Android's hardware Wi-Fi Low-Latency Lock (`WifiManager.WifiLock`) to disable power-save DTIM sleep, paired with a live OFF-vs-ON 8-packet gateway latency & jitter A/B comparator (`WifiAnalyzerEngine.setLowLatencyLockEnabled`, `UltraNetworkDiagnosticsEngine.benchmarkWifiLowLatencyLock`).
48. **Wi-Fi 6 GHz PSC & Multi-Band Actionable Router Tuning Advisor** *(Wi-Fi Alliance 6E/7 / r/mikrotik / r/HomeNetworking)* — Scores current Wi-Fi tuning (`0–100`) and produces prioritized concrete fixes: flags 2.4 GHz 40 MHz channel hogging, non-1/6/11 channels, 6 GHz non-PSC channels (suggesting nearest IEEE PSC channel), 5 GHz DFS radar alternatives, missing 802.11k/v on mesh, missing PMF, WPS, and QBSS overload (`WifiOptimizerEngine.buildWifiOptimizationPlan`).
49. **802.11mc Wi-Fi RTT Hardware Ranging & ITU-R P.1238 Multi-Wall Indoor Propagation Planner** *(Android `WifiRttManager` API 28+ & ITU-R P.1238-11)* — Performs sub-meter hardware Time-of-Flight ranging against 802.11mc responder APs and provides an interactive multi-wall/multi-floor indoor path loss & RSSI predictor across Drywall, Glass, Brick, Concrete, Reinforced Concrete, and Metal Doors (`WifiAnalyzerEngine.measureWifiRttDistances`, `WifiOptimizerEngine.computeIndoorPropagation`).

### Advanced DNS Intelligence, Encrypted DNS & Domain Security (50–53)
50. **Full Wire-Level Multi-Record DNS Inspector (`dig`)** *(HE.NET Network Tools replacement)* — Pure-Kotlin RFC 1035/3596/6844 UDP+TCP (`TC=1` automatic TCP fallback) resolver supporting 10 RR types (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA`, `SRV`, `CAA`, `PTR` with auto `in-addr.arpa`/`ip6.arpa`), compression pointers, TTLs, and EDNS0 DNSSEC `AD` flags (`WireProtocolCodec`, `UltraNetworkDiagnosticsEngine.queryDnsRecords`).
51. **Encrypted DNS Transport Race (`UDP :53` vs. `DoT RFC 7858 :853` vs. `DoH RFC 8484 :443`)** *(r/homelab / privacy benchmarks)* — Concurrently benchmarks real wire-format queries across plain UDP, TLS-wrapped DoT, and binary HTTPS DoH on Cloudflare, Google, Quad9, and AdGuard, recommending the fastest Android Private DNS hostname (`UltraNetworkDiagnosticsEngine.benchmarkEncryptedDns`).
52. **DNS Hijacking, Transparent Proxy, DNSSEC Validation & Leak Auditor** *(ISP port-53 interception & privacy check)* — Probes randomized `.invalid` NXDOMAIN hijacking, compares plain UDP `1.1.1.1` against encrypted DoH `1.1.1.1` to detect transparent port-53 proxies, validates DNSSEC `AD` + `dnssec-failed.org` `SERVFAIL` refusal, and identifies the active upstream resolver (`UltraNetworkDiagnosticsEngine.runDnsSecurityAudit`).
53. **Domain & Email Security Auth Auditor (`SPF`, `DMARC`, `CAA`, `MX`, `DNSSEC`)** *(r/homelab / r/sysadmin mail hardening)* — Inspects `MX`, `TXT` (`v=spf1` `-all`/`~all`), `_dmarc` (`v=DMARC1` `p=reject`/`quarantine`/`none`), `CAA`, and DNSSEC validation to produce a `0–100` (`A+`–`D`) security grade (`WireProtocolCodec.evaluateDomainEmailAudit`, `UltraNetworkDiagnosticsEngine.auditDomainEmailSecurity`).

### Transport-Layer Gaming, VoIP, Web Waterfall, NTP, BGP & IPv6/BDP (54–59)
54. **STUN RFC 5389 / RFC 5780 Gaming NAT Behavior & Type Classifier** *(r/HomeNetworking / P2P gaming / Tailscale direct)* — Pure-Kotlin binary STUN client probing two independent STUN servers over one shared local UDP socket (`XOR-MAPPED-ADDRESS` + `CHANGE-REQUEST`) to classify **Open Public (NAT Type 1)**, **Full/Restricted Cone (NAT Type 2)**, **Symmetric NAT (NAT Type 3 Strict)**, or **UDP Blocked** (`WireProtocolCodec`, `UltraNetworkDiagnosticsEngine.runStunNatTest`).
55. **ITU-T G.107 E-Model VoIP MOS (`1.0–4.5`) & 50-Packet Burst Stress Tester** *(ITU-T G.107 standard / competitive gaming)* — Executes a 50-packet rapid burst test reporting **P50 / P95 / P99** spikes, **Max Consecutive Loss Burst Run**, RFC-3550 jitter, **R-Factor**, and **VoIP MOS** across **G.711**, **Opus**, and **G.729** codecs with a custom Compose Burst Latency Histogram (`UltraRfAndCalcEngine.computeVoipMos`, `BurstLatencyChart`).
56. **HTTP / HTTPS Socket-Level Timing Waterfall & TTFB Breakdown** *(Web / CDN / proxy latency isolator)* — Independently measures **DNS → TCP Connect → TLS Handshake → TTFB Server Wait → Content Transfer** in milliseconds, inspects CDN cache headers (`CF-Cache-Status`, `X-Cache`, `Age`) and `Alt-Svc` HTTP/3 QUIC advertisement, rendered on a color-coded Waterfall Bar Chart (`UltraNetworkDiagnosticsEngine.measureHttpWaterfall`, `HttpTimingWaterfallChart`).
57. **NTPv4 (RFC 5905) Stratum & Precision Clock Drift Analyzer** *(2FA TOTP / TLS / WireGuard clock skew debugging)* — Pure-Kotlin 48-byte binary SNTP/NTPv4 UDP:123 client computing RFC 5905 clock offset `θ`, network delay `δ`, Stratum, Reference ID (`GPS`/IPv4), and root dispersion with `>500 ms` clock-drift alerts (`WireProtocolCodec.parseNtpResponse`, `UltraNetworkDiagnosticsEngine.queryNtpClock`).
58. **BGP / ASN Prefix & RPKI ROA Origin Validation Inspector** *(HE.NET / RIPEstat keyless API)* — Queries keyless RIPEstat APIs on demand to inspect an IP's Autonomous System (`ASxxxxx`), announced BGP CIDR prefix, AS holder, and cryptographic **RPKI ROA** status (`VALID` / `INVALID` / `UNKNOWN`) (`UltraNetworkDiagnosticsEngine.lookupBgpAsn`).
59. **IPv6 Dual-Stack CIDR, Modified EUI-64 & TCP BDP / Window Scale Calculator** *(r/networking daily engineering toolkit)* — Offline RFC 5952 IPv6 compression/expansion, prefix/range/scope classifier (`GUA`/`ULA`/`Link-Local`/`Multicast`), RFC 4291 MAC→Modified EUI-64 SLAAC generator, and TCP Bandwidth-Delay Product (BDP) + RFC 7323 Window Scale & 64 KB cap calculator (`UltraRfAndCalcEngine`).

### 5G / LTE RF Deep Optimization, Congestion Index & Satellite NTN (60–63)
60. **5G / LTE Tower Congestion & PRB Load Estimator (RSRP–RSRQ–SINR Decoupling)** *(3GPP analytical load research / r/tmobileisp)* — Decouples antenna coverage (`RSRP`) from base station traffic load (`RSRQ` & `SINR`) to estimate PRB Load `%` (`0–100%`) and diagnose `Clear`, `Moderate Load`, `Congested Tower`, `Interference-Limited`, or `Coverage-Limited` (`UltraRfAndCalcEngine.estimateCellCongestion`).
61. **5G SA vs. NSA Stability, Generation Flap Rate & Handoff Ping-Pong Analyzer** *(r/cellmapper / 5G mobility optimization)* — Analyzes logged RF events and samples to count `A → B → A` tower ping-pong oscillations (within 3-min windows), `5G ↔ 4G` flaps/hour, technology time-share `%` (`5G SA`, `5G NSA`, `4G LTE`, `3G/2G`), and Stability Score (`0–100`) (`UltraRfAndCalcEngine.analyzeCellStability`).
62. **Satellite / Non-Terrestrial Network (NTN) Direct-to-Cell Indicator & COST-231 Hata Outdoor Model** *(Android 15+ NTN API / r/Starlink / outdoor FWA engineering)* — Reads Android 15+ `ServiceState.isUsingNonTerrestrialNetwork()` + 3GPP Rel-17 NTN band/operator signatures (`n255`/`n256`) and provides an interactive **Okumura-Hata / COST-231 Hata** non-line-of-sight outdoor propagation calculator for Urban, Suburban, and Rural clutter (`CellularAnalyzerEngine`, `UltraRfAndCalcEngine.computeCost231Hata`).
63. **Dual-SIM Simultaneous Side-by-Side Carrier Comparison & Smart Data SIM Recommender** *(Dual-SIM / eSIM travelers)* — Simultaneously reads all active SIM slots, compares Operator, Gen, Band, RSRP, SINR, Peak PHY Mbps, and Congestion Load side-by-side, and recommends the highest-scoring data SIM (`CellularAnalyzerEngine.readAllSimSlots`, `UltraRfAndCalcEngine.compareDualSim`).

### Automation, Persistence & Homelab Integration (64–66)
64. **Room-Persisted Before / After Network Baseline Snapshots & Delta Comparator (Room v3 + `MIGRATION_2_3`)** *(Proof of router/antenna optimization gains)* — Persists named Before/After snapshots (`network_snapshots`) and computes exact side-by-side deltas (`Δ Wi-Fi dB`, `Δ Ping ms`, `Δ Download Mbps`, `Δ Score`) (`NetworkSnapshotEntity`, `BaselineSnapshotsCard`).
65. **1-Tap Full-Stack "Auto Network Optimizer" Audit Wizard** *(Unified end-to-end optimizer)* — Coordinates Wi-Fi spectrum/QBSS/Sticky-Client, Gateway-vs-WAN bottleneck, DNS Hijack/DNSSEC, STUN NAT, and Cellular Congestion into a single `0–100` score + prioritized remediation checklist directly on the Live Dashboard (`MainViewModel.runFullStackAutoAudit`, `UltraRfAndCalcEngine.synthesizeFullStackAudit`).
66. **LAN Device Inventory CSV Export & Strictly Opt-In Homelab / Home Assistant JSON Webhook Pusher** *(r/homelab / r/HomeAssistant integration)* — Exports complete discovered LAN device inventories (IP, MAC, vendor, nickname, trust state, timestamps) to RFC-4180 CSV and provides a strictly user-triggered JSON snapshot exporter & HTTP/HTTPS Webhook pusher for Home Assistant, Node-RED, or Grafana (`RfDataExporter.exportLanInventoryCsv`, `RfDataExporter.buildHomelabTelemetryJson`, `UltraNetworkDiagnosticsEngine.pushHomelabWebhook`).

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
