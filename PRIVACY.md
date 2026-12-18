# WiCellLog Privacy Policy

**Effective Date:** 2026-12-18  
**Application:** WiCellLog (`com.wicelllog.analyzer`)

WiCellLog is designed as a **local-first, zero-ad, zero-analytics** Android RF and network analyzer.

## 1. Local Storage First
All recorded Wi-Fi scans, cellular telemetry samples, RF handoff events, Drive-Test sessions, discovered LAN hosts & trusted device watchlists, continuous Host Watcher targets, Wake-on-LAN targets, Before/After Network Baseline Snapshots, and cached cell tower coordinates are stored strictly on your device in local Room SQLite (`wicelllog.db`) and DataStore preferences. Wi-Fi QR codes are encoded 100% locally in memory and passwords are never saved or transmitted. WiCellLog has **no user accounts, no advertising SDKs, no crash trackers, and no analytics servers**.

## 2. Optional & Transparent Network Requests
WiCellLog only sends outbound internet requests when explicitly used or enabled by the user:
1. **OpenStreetMap Map Tiles (`osmdroid`)**: Fetches standard OSM raster map tiles when you open the **Tower Map** tab and caches them inside the app's private cache directory.
2. **BeaconDB Cell Tower Geolocation (Toggleable in Settings)**: When enabled, sends only anonymous serving cell radio identifiers (`radioType`, `MCC`, `MNC`, `LAC/TAC`, `cellId`) to `https://api.beacondb.net/v1/geolocate` to resolve the tower's approximate map coordinates. No IMEI, IMSI, phone number, or GPS coordinates are uploaded. You can disable this toggle at any time and import an offline OpenCelliD CSV file for 100% offline tower mapping.
3. **Optional OpenCelliD API**: Used only if you manually paste your own OpenCelliD API key in Settings.
4. **Diagnostic Tools (User-Triggered Only)**: Ping, DNS Benchmark, Multi-Record DNS Inspector, Encrypted DNS Race (UDP :53 / DoT :853 / DoH :443 against Cloudflare, Google, Quad9, AdGuard), DNS Hijacking & DNSSEC Auditor, Domain SPF/DMARC/CAA Auditor, STUN RFC 5780 Gaming NAT Test (`stun.cloudflare.com`, `stun.l.google.com`, `stun.stunprotocol.org`), 50-Packet Burst Stress & VoIP MOS, HTTP/HTTPS Timing Waterfall, NTPv4 Clock Drift (`time.cloudflare.com` or user server), BGP/ASN & RPKI Inspector (`https://stat.ripe.net/`), Port Scan, LAN Scan, Host Watcher, mDNS/UPnP, Wake-on-LAN, Visual Traceroute, Path MTU Discovery, TLS/HTTP Inspector, Router Security Audit, Local LAN Mini-iPerf, **Check Public IP / WAN NAT Audit** (`https://ipwho.is/`), **Bufferbloat & WAN Speed Test** (`https://speed.cloudflare.com/`), **WHOIS / RDAP Lookup** (`https://rdap.org/`), and the **Homelab / Home Assistant Webhook Pusher** (only to the exact URL typed by the user) run strictly when you tap them.

## 3. Permissions Explained
- **`ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` / `NEARBY_WIFI_DEVICES`**: Required by Android to read Wi-Fi SSID/BSSID, nearby Wi-Fi scan results, 802.11mc Wi-Fi RTT ranging, cellular `CellInfo` tower IDs, and to plot your position & drive-test route on the local tower map.
- **`READ_PHONE_STATE`**: Required by Android to detect Dual-SIM slots and 5G NR NSA/SA display states. WiCellLog never reads call logs, SMS, contacts, or phone numbers.
- **`ACCESS_WIFI_STATE` / `CHANGE_WIFI_STATE` / `CHANGE_WIFI_MULTICAST_STATE` / `WAKE_LOCK` / `ACCESS_NETWORK_STATE` / `INTERNET`**: Required for Wi-Fi scanning, Android `WIFI_MODE_FULL_LOW_LATENCY` lock, local LAN/port scanning, mDNS/UPnP multicast discovery, ping/DNS tools, and map tiles.
- **`FOREGROUND_SERVICE` / `POST_NOTIFICATIONS`**: Used only when you start an active Drive-Test logging session or enable low-signal alerts.
- **`SYSTEM_ALERT_WINDOW`**: Optional; used only if you explicitly enable the Floating RF HUD overlay.

## 4. Data Export & Deletion
You control all data on your device. You may export logs via CSV, JSON, GeoJSON, KML, WiGLE v1.4 CSV, LAN Device Inventory CSV, Homelab Telemetry JSON, Floor Plan Heatmap PNG, or Markdown Diagnostic Report using Android's system share sheet, delete individual sessions or baseline snapshots inside the app, adjust automatic retention pruning in Settings, or uninstall the app to remove all local data permanently.
