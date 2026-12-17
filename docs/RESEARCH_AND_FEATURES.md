# WiCellLog — Market Trends, User Pain Points, 24 Integrated Features & Cell Tower Geolocation Architecture

This document records the research and architectural blueprint behind **WiCellLog** (Android Wi-Fi 6E/7, LAN Diagnostic Toolkit & 5G/LTE Cellular Tower Analyzer).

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

## 3. All 24 Integrated Features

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
