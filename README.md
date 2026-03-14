# 🔍 NetScanner — Home Network Scanner

A local web application that scans your home network and displays everything it can find — devices, open ports, manufacturer info, WiFi details, public IP, and more.

## What it collects

| Category | Data |
|---|---|
| **Local network** | All IPv4 interfaces, netmask, MAC addresses |
| **Gateway & DNS** | Default gateway IP, configured DNS servers |
| **WiFi** | SSID, signal strength, channel, auth type, radio type |
| **Connected devices** | IP, MAC, hostname (reverse DNS), device icon guess |
| **Device vendor** | Manufacturer name looked up via MAC OUI |
| **Open ports** | TCP connect scan on 16 common ports per device |
| **Public IP** | Your external IP, ISP name, city/country, timezone |

## Requirements

- Python 3.9 or newer
- Windows 10/11 (Linux/macOS also work with minor differences)
- No admin/root required

## Setup

```bash
cd network-scanner

# Create a virtual environment (optional but recommended)
python -m venv .venv
.venv\Scripts\activate      # Windows
# source .venv/bin/activate # Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

## Run

```bash
python app.py
```

Then open **http://localhost:8000** in your browser.

## Usage

1. **Sidebar** loads automatically — shows your interfaces, gateway, WiFi info, and public IP.
2. The **subnet field** is auto-filled from your detected network (e.g. `192.168.1.0/24`).
3. Click **▶ Start Scan** — devices appear in real time as they are found.
4. **Click any device card** to run a port scan on that device (shows open ports + looks up the vendor).
5. Click **⬇ Export JSON** to save all results.

## How it works

```
Browser (UI)
    │ WebSocket + REST
    ▼
FastAPI server (app.py)   ← runs on your machine
    │
    ▼
scanner.py
    ├── get_network_interfaces()   psutil / ipconfig
    ├── get_default_gateway()      ipconfig
    ├── get_dns_servers()          ipconfig /all
    ├── get_wifi_info()            netsh wlan
    ├── get_arp_table()            arp -a
    ├── ping_host()                ping subprocess
    ├── resolve_hostname()         socket.gethostbyaddr()
    ├── scan_ports()               TCP connect scan
    └── get_public_ip_info()       ip-api.com (free, no key)
```

The scan runs 64 threads in parallel. A typical `/24` (254 hosts) completes in **15–45 seconds** depending on your network.

## Changing the port

Edit the last line of `app.py`:

```python
uvicorn.run(app, host="0.0.0.0", port=8000, ...)
#                                        ^^^^
```

## Notes

- **Ping blocking**: Some devices (smart TVs, some phones) block ICMP but still appear via ARP. These show as `ARP only` instead of `Online`.
- **Vendor lookup**: Uses `api.macvendors.com` (free, 1 req/sec limit). Triggered when you open the port scan modal for a device.
- **Public IP**: Uses `ip-api.com` (free, no API key needed). Loaded once on startup.
- **Port scan**: TCP connect scan only — no raw sockets required, no admin needed.
