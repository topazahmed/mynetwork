"""
NetScanner — FastAPI backend
Run with:  python app.py
Then open  http://localhost:8000
"""

import asyncio
import ipaddress
import json
import logging
import threading
from pathlib import Path
from typing import List

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from scanner import (
    DEFAULT_PORTS,
    get_arp_table,
    get_default_gateway,
    get_dns_servers,
    get_mac_vendor,
    get_network_interfaces,
    get_public_ip_info,
    get_scan_presets,
    get_wifi_info,
    scan_network,
    scan_ports,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(name)s  %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(title="NetScanner", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.get("/")
async def index():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/info")
async def network_info():
    """Return local network interfaces, gateway, DNS, subnets, WiFi, ARP count."""
    interfaces = await asyncio.to_thread(get_network_interfaces)
    gateway    = await asyncio.to_thread(get_default_gateway)
    dns        = await asyncio.to_thread(get_dns_servers)
    wifi       = await asyncio.to_thread(get_wifi_info)
    arp        = await asyncio.to_thread(get_arp_table)

    subnets = []
    for iface in interfaces:
        if iface["ip"] and iface["netmask"]:
            try:
                net = ipaddress.ip_network(
                    f"{iface['ip']}/{iface['netmask']}", strict=False
                )
                subnets.append({
                    "network":    str(net),
                    "interface":  iface["name"],
                    "host_count": net.num_addresses - 2,
                })
            except Exception:
                pass

    return {
        "interfaces": interfaces,
        "gateway":    gateway,
        "dns_servers": dns,
        "subnets":    subnets,
        "wifi":       wifi,
        "arp_count":  len(arp),
    }


@app.get("/api/public-ip")
async def public_ip():
    """Return public IP and geolocation (may take a few seconds)."""
    return await asyncio.to_thread(get_public_ip_info)


@app.get("/api/arp")
async def arp_table():
    """Return the current OS ARP cache as a list."""
    table = await asyncio.to_thread(get_arp_table)
    return {"arp": [{"ip": k, "mac": v} for k, v in table.items()]}


@app.get("/api/presets")
async def list_presets():
    """Return available scan presets with their descriptions."""
    return get_scan_presets()


class PortScanRequest(BaseModel):
    ip:      str
    ports:   List[int] = DEFAULT_PORTS
    timeout: float = 0.5


@app.post("/api/scan-ports")
async def port_scan(req: PortScanRequest):
    """TCP connect scan on the requested host and ports."""
    results = await asyncio.to_thread(scan_ports, req.ip, req.ports, req.timeout)
    return {"ip": req.ip, "ports": results, "open_count": len(results)}


class VendorRequest(BaseModel):
    mac: str


@app.post("/api/vendor")
async def mac_vendor_lookup(req: VendorRequest):
    """Look up device manufacturer by MAC address (rate-limited free API)."""
    vendor = await asyncio.to_thread(get_mac_vendor, req.mac)
    return {"mac": req.mac, "vendor": vendor}


# ── WebSocket — live scan ─────────────────────────────────────────────────────

@app.websocket("/ws/scan")
async def ws_scan(websocket: WebSocket):
    await websocket.accept()
    logger.info("WebSocket client connected")

    async def send(payload: dict):
        try:
            await websocket.send_text(json.dumps(payload))
        except Exception:
            pass

    loop = asyncio.get_running_loop()

    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)

            if msg.get("action") != "start_scan":
                continue

            subnet = msg.get("subnet", "192.168.1.0/24").strip()
            preset = msg.get("preset", "balanced").strip()
            if preset not in ("fast", "balanced", "accurate"):
                preset = "balanced"

            # Validate
            try:
                net = ipaddress.ip_network(subnet, strict=False)
                if net.num_addresses > 65536:
                    await send({"type": "error",
                                "message": "Subnet too large (max /16 = 65,534 hosts). Please use a smaller range."})
                    continue
            except ValueError as exc:
                await send({"type": "error", "message": str(exc)})
                continue

            total_hosts = net.num_addresses - 2
            await send({"type": "scan_started", "subnet": subnet,
                        "total_hosts": total_hosts, "preset": preset})

            # Callbacks (called from worker threads → schedule on event loop)
            def on_device(device: dict):
                asyncio.run_coroutine_threadsafe(
                    send({"type": "device_found", "device": device}), loop
                )

            def on_device_updated(device: dict):
                asyncio.run_coroutine_threadsafe(
                    send({"type": "device_updated", "device": device}), loop
                )

            def on_progress(done: int, total: int):
                pct = round(done / total * 100, 1) if total else 0
                asyncio.run_coroutine_threadsafe(
                    send({"type": "progress", "done": done, "total": total, "percent": pct}),
                    loop,
                )

            def on_phase_change(phase: str, total: int):
                asyncio.run_coroutine_threadsafe(
                    send({"type": "phase_changed", "phase": phase, "total": total}),
                    loop,
                )

            def run_scan():
                try:
                    devices = scan_network(
                        subnet,
                        preset=preset,
                        on_host_found=on_device,
                        on_device_updated=on_device_updated,
                        on_progress=on_progress,
                        on_phase_change=on_phase_change,
                    )
                    asyncio.run_coroutine_threadsafe(
                        send({"type": "scan_complete", "total_found": len(devices), "devices": devices}),
                        loop,
                    )
                except Exception as exc:
                    asyncio.run_coroutine_threadsafe(
                        send({"type": "error", "message": str(exc)}), loop
                    )

            threading.Thread(target=run_scan, daemon=True).start()

    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected")
    except Exception as exc:
        logger.error("WebSocket error: %s", exc)


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    print("\n  🔍  NetScanner  →  http://localhost:8000\n")
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
