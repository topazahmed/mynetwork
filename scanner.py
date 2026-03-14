"""
Network scanning utilities for NetScanner.
Works on Windows (primary), Linux, and macOS.
No admin/root privileges required for most operations.
"""

import socket
import subprocess
import threading
import ipaddress
import re
import platform
import time
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Optional, Callable

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from scapy.all import ARP, Ether, srp  # type: ignore
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

logger = logging.getLogger(__name__)
IS_WINDOWS = platform.system().lower() == "windows"

# ── Port → Service mapping ────────────────────────────────────────────────────
PORT_SERVICES: Dict[int, str] = {
    20: "FTP-Data",   21: "FTP",        22: "SSH",        23: "Telnet",
    25: "SMTP",       53: "DNS",        67: "DHCP",       69: "TFTP",
    80: "HTTP",       102: "S7",        110: "POP3",      111: "RPCBind",
    123: "NTP",       135: "MS-RPC",    137: "NetBIOS-NS",138: "NetBIOS-DGM",
    139: "NetBIOS",   143: "IMAP",      161: "SNMP",      162: "SNMP-Trap",
    443: "HTTPS",     445: "SMB",       465: "SMTPS",     500: "IKE",
    502: "Modbus",    514: "Syslog",    515: "LPD",       548: "AFP",
    554: "RTSP",      587: "SMTP",      631: "IPP",       873: "rsync",
    993: "IMAPS",     995: "POP3S",     1194: "OpenVPN",  1433: "MSSQL",
    1521: "Oracle",   1723: "PPTP",     1883: "MQTT",     1935: "RTMP",
    2049: "NFS",      2222: "SSH-Alt",  3000: "HTTP",     3306: "MySQL",
    3389: "RDP",      4840: "OPC-UA",   5000: "HTTP",     5001: "HTTP",
    5432: "PostgreSQL",5900: "VNC",     5985: "WinRM",    5986: "WinRM-S",
    6379: "Redis",    7000: "HTTP",     8000: "HTTP",     8008: "HTTP",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",8554: "RTSP-Alt", 8883: "MQTT-TLS",
    8888: "HTTP-Alt", 9000: "HTTP",     9090: "HTTP",     9100: "Printer",
    9200: "Elasticsearch", 9443: "HTTPS-Alt", 10000: "Webmin",
    11211: "Memcached", 27017: "MongoDB", 32400: "Plex",
}

DEFAULT_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 3389, 5900, 8080, 8443,
]

# Comprehensive port list for balanced/accurate presets
MEDIUM_PORTS: List[int] = sorted(set([
    # Web & HTTP
    80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000, 5001, 7000, 9000, 9090, 9443,
    # Remote access
    22, 23, 3389, 5900, 5901, 2222,
    # FTP / file transfer
    20, 21, 69,
    # Mail
    25, 110, 143, 465, 587, 993, 995,
    # DNS / DHCP / NTP
    53, 67, 123,
    # Windows / SMB
    135, 137, 138, 139, 445, 5985, 5986,
    # Databases
    1433, 1521, 3306, 5432, 6379, 27017, 9200, 11211,
    # Media / streaming
    554, 1935, 8554, 32400,
    # Printers
    515, 631, 9100,
    # IoT / smart home
    1883, 8883, 4840, 502,
    # NAS / file sharing
    548, 2049, 111, 873, 10000,
    # VPN
    500, 1194, 1723,
    # SNMP
    161, 162,
    # Misc
    3128, 6667,
]))

# Ports tried in parallel during host discovery.
# A *refused* connection still proves the host is alive (it answered the ARP).
DISCOVERY_PORTS: List[int] = [
    80, 443, 8080, 8443,   # web UIs (routers, TVs, cameras, NAS)
    22, 23, 21,            # SSH / Telnet / FTP
    445, 139,              # SMB (Windows / NAS)
    554, 1935,             # RTSP (cameras, streaming boxes)
    5000, 5001,            # Synology / Plex / misc smart-home
    8888, 9000,            # misc HTTP
    1883, 8883,            # MQTT (smart-home hubs)
    9100, 631,             # printers
    7,                     # Echo (many embedded devices respond)
]

# ── Scan Presets ──────────────────────────────────────────────────────────────

SCAN_PRESETS: Dict[str, Dict] = {
    "fast": {
        "label":           "Fast",
        "icon":            "\u26a1",
        "description":     "Quick host discovery only, no port scanning.",
        "ping_timeout_ms": 600,
        "tcp_timeout":     0.25,
        "max_workers":     150,
        "scan_ports":      False,
        "ports":           [],
        "port_timeout":    0.3,
        "banner_grab":     False,
    },
    "balanced": {
        "label":           "Balanced",
        "icon":            "\u2696\ufe0f",
        "description":     f"Discovery + {len(DEFAULT_PORTS)} common ports.",
        "ping_timeout_ms": 900,
        "tcp_timeout":     0.35,
        "max_workers":     80,
        "scan_ports":      True,
        "ports":           DEFAULT_PORTS,
        "port_timeout":    0.5,
        "banner_grab":     False,
    },
    "accurate": {
        "label":           "Accurate",
        "icon":            "\U0001f52c",
        "description":     f"Thorough: {len(MEDIUM_PORTS)} ports + service banners.",
        "ping_timeout_ms": 1200,
        "tcp_timeout":     0.4,
        "max_workers":     50,
        "scan_ports":      True,
        "ports":           MEDIUM_PORTS,
        "port_timeout":    1.0,
        "banner_grab":     True,
    },
}


def get_scan_presets() -> Dict:
    """Return preset metadata for the API (omits full port lists)."""
    return {
        k: {
            "label":       v["label"],
            "icon":        v["icon"],
            "description": v["description"],
            "port_count":  len(v["ports"]),
        }
        for k, v in SCAN_PRESETS.items()
    }


# ── Network Interfaces ────────────────────────────────────────────────────────

def get_network_interfaces() -> List[Dict]:
    """Return list of active IPv4 interfaces with ip, netmask, and MAC."""
    interfaces = []

    if HAS_PSUTIL:
        try:
            addrs   = psutil.net_if_addrs()
            stats   = psutil.net_if_stats()
            for name, addr_list in addrs.items():
                if name in stats and not stats[name].isup:
                    continue
                ip = netmask = mac = None
                for addr in addr_list:
                    if addr.family == socket.AF_INET:
                        if addr.address and not addr.address.startswith("127."):
                            ip      = addr.address
                            netmask = addr.netmask
                    elif addr.family == psutil.AF_LINK:
                        if addr.address:
                            mac = addr.address.upper()
                if ip:
                    interfaces.append({
                        "name":    name,
                        "ip":      ip,
                        "netmask": netmask or "",
                        "mac":     mac or "",
                    })
            return interfaces
        except Exception as e:
            logger.warning("psutil interface detection failed: %s", e)

    # Fallback: parse ipconfig (Windows)
    try:
        out = subprocess.check_output(
            "ipconfig", shell=True, text=True, stderr=subprocess.DEVNULL
        )
        current: Dict = {}
        for line in out.splitlines():
            if line and not line.startswith(" ") and ":" in line:
                if current.get("ip"):
                    interfaces.append(current)
                current = {"name": line.strip().rstrip(":"), "ip": "", "netmask": "", "mac": ""}
            m = re.search(r"IPv4 Address.*?:\s*([\d.]+)", line)
            if m:
                current["ip"] = m.group(1).replace("(Preferred)", "").strip()
            m = re.search(r"Subnet Mask.*?:\s*([\d.]+)", line)
            if m:
                current["netmask"] = m.group(1)
        if current.get("ip"):
            interfaces.append(current)
    except Exception as e:
        logger.error("Fallback interface detection failed: %s", e)

    return interfaces


def get_default_gateway() -> Optional[str]:
    """Return the default gateway IP."""
    try:
        if IS_WINDOWS:
            out = subprocess.check_output(
                "ipconfig", shell=True, text=True, stderr=subprocess.DEVNULL
            )
            for line in out.splitlines():
                m = re.search(r"Default Gateway.*?:\s*([\d.]+)", line)
                if m:
                    gw = m.group(1).strip()
                    if gw and gw != "0.0.0.0":
                        return gw
        else:
            out = subprocess.check_output(
                "ip route 2>/dev/null || netstat -rn", shell=True, text=True
            )
            m = re.search(r"(?:default|0\.0\.0\.0)\s+(?:via\s+)?([\d.]+)", out)
            if m:
                return m.group(1)
    except Exception as e:
        logger.error("Gateway detection failed: %s", e)
    return None


def get_dns_servers() -> List[str]:
    """Return list of configured DNS server IPs."""
    servers: List[str] = []
    try:
        if IS_WINDOWS:
            out = subprocess.check_output(
                "ipconfig /all", shell=True, text=True, stderr=subprocess.DEVNULL
            )
            in_dns = False
            for line in out.splitlines():
                m = re.search(r"DNS Servers.*?:\s*([\d.]+)", line)
                if m:
                    servers.append(m.group(1))
                    in_dns = True
                elif in_dns:
                    m2 = re.match(r"^\s+([\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3})\s*$", line)
                    if m2:
                        servers.append(m2.group(1))
                    else:
                        in_dns = False
        else:
            with open("/etc/resolv.conf") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        servers.append(line.split()[1])
    except Exception as e:
        logger.error("DNS detection failed: %s", e)
    return list(dict.fromkeys(servers))  # deduplicate, preserve order


# ── Public IP & Geolocation ───────────────────────────────────────────────────

def get_public_ip_info() -> Dict:
    """Return public IP + geolocation data from ip-api.com (free, no key)."""
    if not HAS_REQUESTS:
        return {}
    try:
        r = requests.get("http://ip-api.com/json/", timeout=8)
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        logger.warning("Public IP lookup failed: %s", e)
    return {}


# ── WiFi Info ─────────────────────────────────────────────────────────────────

def get_wifi_info() -> Dict:
    """Return current WiFi connection details (Windows only for now)."""
    info: Dict = {}
    if not IS_WINDOWS:
        return info
    try:
        out = subprocess.check_output(
            "netsh wlan show interfaces",
            shell=True, text=True, stderr=subprocess.DEVNULL
        )
        patterns = {
            "ssid":           r"(?<![A-Za-z])SSID\s*:\s*(.+)",
            "bssid":          r"BSSID\s*:\s*(.+)",
            "signal":         r"Signal\s*:\s*(.+)",
            "channel":        r"Channel\s*:\s*(\d+)",
            "radio_type":     r"Radio type\s*:\s*(.+)",
            "authentication": r"Authentication\s*:\s*(.+)",
            "receive_rate":   r"Receive rate.*?:\s*(.+)",
            "transmit_rate":  r"Transmit rate.*?:\s*(.+)",
        }
        for line in out.splitlines():
            for key, pattern in patterns.items():
                if key not in info:
                    m = re.search(pattern, line)
                    if m:
                        info[key] = m.group(1).strip()
    except Exception:
        pass

    # Retrieve the saved password for the connected SSID
    if info.get("ssid") and IS_WINDOWS:
        try:
            key_out = subprocess.check_output(
                f'netsh wlan show profile name="{info["ssid"]}" key=clear',
                shell=True, text=True, stderr=subprocess.DEVNULL
            )
            m = re.search(r"Key Content\s*:\s*(.+)", key_out)
            if m:
                info["password"] = m.group(1).strip()
        except Exception:
            pass

    return info


# ── ARP Cache ─────────────────────────────────────────────────────────────────

def get_arp_table() -> Dict[str, str]:
    """Return {ip: mac} dictionary from the OS ARP cache."""
    table: Dict[str, str] = {}
    try:
        cmd = "arp -a" if IS_WINDOWS else "arp -n"
        out = subprocess.check_output(
            cmd, shell=True, text=True, stderr=subprocess.DEVNULL
        )
        mac_pattern = r"([\da-fA-F]{2}[:\-]){5}[\da-fA-F]{2}"
        for line in out.splitlines():
            ip_m  = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            mac_m = re.search(mac_pattern, line)
            if ip_m and mac_m:
                ip  = ip_m.group(1)
                mac = mac_m.group(0).replace("-", ":").upper()
                if mac != "FF:FF:FF:FF:FF:FF" and not mac.startswith("01:"):
                    table[ip] = mac
    except Exception as e:
        logger.error("ARP table read failed: %s", e)
    return table


# ── Ping ──────────────────────────────────────────────────────────────────────

def ping_host(ip: str, timeout_ms: int = 1000) -> bool:
    """Send a single ICMP echo request. Returns True if the host responds."""
    try:
        if IS_WINDOWS:
            cmd = f"ping -n 1 -w {timeout_ms} {ip}"
        else:
            timeout_s = max(1, timeout_ms // 1000)
            cmd = f"ping -c 1 -W {timeout_s} {ip}"
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True,
            timeout=(timeout_ms / 1000) + 2
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except Exception:
        return False


def ping_host_ttl(ip: str, timeout_ms: int = 1000) -> tuple:
    """Ping and return (alive: bool, ttl: int).  ttl=0 means the value could not be read."""
    try:
        if IS_WINDOWS:
            cmd = f"ping -n 1 -w {timeout_ms} {ip}"
        else:
            timeout_s = max(1, timeout_ms // 1000)
            cmd = f"ping -c 1 -W {timeout_s} {ip}"
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True,
            timeout=(timeout_ms / 1000) + 2,
        )
        if result.returncode == 0:
            m = re.search(r"[Tt][Tt][Ll]=(\d+)", result.stdout)
            ttl = int(m.group(1)) if m else 0
            return True, ttl
        return False, 0
    except Exception:
        return False, 0


def guess_os_from_ttl(ttl: int) -> str:
    """
    Estimate OS type from the received ICMP TTL.
    Common initial TTLs (LAN hops subtract 1-2):
      Windows          -> 128  (received ~126-128)
      Linux / Android  -> 64   (received ~62-64)
      macOS / iOS      -> 64   (received ~62-64)
      Cisco IOS / HP   -> 255  (received ~253-255)
    """
    if ttl <= 0:
        return ""
    if ttl >= 240:
        return "Network Device"   # Cisco / Juniper / HP switches start at 255
    if ttl >= 100:
        return "Windows"          # Windows starts at 128
    if ttl >= 50:
        return "Linux / macOS"    # Linux, macOS, Android, iOS all start at 64
    if ttl >= 30:
        return "Network Device"   # some embedded gear uses TTL=32
    return ""


def tcp_probe_alive(ip: str, ports: List[int] = None, timeout: float = 0.4) -> bool:
    """
    Attempt TCP connections to multiple ports IN PARALLEL.
    Returns True as soon as any port is *open* OR returns *connection refused*
    (refused = host is up, port just isn't listening).
    This reliably detects phones, TVs, and IoT devices that block ICMP ping.
    """
    if ports is None:
        ports = DISCOVERY_PORTS

    alive   = [False]
    ev      = threading.Event()

    def _try(port: int):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                rc = s.connect_ex((ip, port))
                # rc==0 → open; 10061/111 → ECONNREFUSED → host is UP
                if rc == 0 or rc in (10061, 111):
                    alive[0] = True
                    ev.set()
        except (ConnectionRefusedError, OSError):
            alive[0] = True
            ev.set()
        except Exception:
            pass

    threads = [threading.Thread(target=_try, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    ev.wait(timeout=timeout + 0.15)
    return alive[0]


def _warmup_arp(subnet: str) -> None:
    """
    Ping the subnet broadcast address so that nearby devices ARP-reply and
    populate our local ARP cache before the main sweep begins.
    """
    try:
        net  = ipaddress.ip_network(subnet, strict=False)
        bcast = str(net.broadcast_address)
        if IS_WINDOWS:
            subprocess.run(
                f"ping -n 3 -w 300 {bcast}",
                shell=True, capture_output=True, timeout=6,
            )
        else:
            subprocess.run(
                f"ping -c 3 -W 1 -b {bcast}",
                shell=True, capture_output=True, timeout=6,
            )
    except Exception:
        pass


# ── Scapy ARP Scan ────────────────────────────────────────────────────────────

def arp_scan_scapy(subnet: str, timeout: float = 2.0) -> Dict[str, str]:
    """
    Send broadcast ARP requests to every host in *subnet* using scapy and
    collect replies.  Returns {ip: mac_uppercase}.
    Requires scapy + Npcap (Windows) and typically admin / elevated privileges.
    Falls back silently (returns {}) if unavailable or insufficient rights.
    """
    if not HAS_SCAPY:
        return {}
    try:
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            timeout=timeout,
            verbose=False,
            retry=1,
        )
        return {rcv.psrc: rcv.hwsrc.upper() for _, rcv in answered}
    except Exception as exc:
        logger.debug("Scapy ARP scan unavailable: %s", exc)
        return {}


# ── Hostname Resolution ───────────────────────────────────────────────────────

def _decode_dns_name(data: bytes, offset: int):
    """Decode a DNS label-encoded name, handling RFC-1035 compression pointers."""
    labels, jumped, max_off, seen = [], False, offset, set()
    while offset < len(data):
        if offset in seen:
            break
        seen.add(offset)
        length = data[offset]
        if length == 0:
            if not jumped:
                max_off = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if not jumped:
                max_off = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels), max_off


def resolve_hostname_mdns(ip: str, timeout: float = 2.0) -> str:
    """Query the mDNS multicast group for a PTR record for *ip*."""
    try:
        parts   = ip.split(".")
        qname   = ".".join(reversed(parts)) + ".in-addr.arpa"
        encoded = b"".join(bytes([len(lbl)]) + lbl.encode() for lbl in qname.split("."))
        encoded += b"\x00"
        packet  = (b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                   + encoded + b"\x00\x0c\x80\x01")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.sendto(packet, ("224.0.0.251", 5353))
        data, _ = sock.recvfrom(1500)
        sock.close()
        if len(data) < 12 or not (int.from_bytes(data[2:4], "big") & 0x8000):
            return ""
        ancount = int.from_bytes(data[6:8], "big")
        if ancount == 0:
            return ""
        offset  = 12
        qdcount = int.from_bytes(data[4:6], "big")
        for _ in range(qdcount):
            while offset < len(data) and data[offset] != 0:
                if (data[offset] & 0xC0) == 0xC0:
                    offset += 2
                    break
                offset += data[offset] + 1
            else:
                offset += 1
            offset += 4
        for _ in range(ancount):
            _, offset = _decode_dns_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype    = int.from_bytes(data[offset:offset + 2], "big")
            offset  += 8
            rdlength = int.from_bytes(data[offset:offset + 2], "big")
            offset  += 2
            if rtype == 12:
                name, _ = _decode_dns_name(data, offset)
                name = name.rstrip(".")
                if name.endswith(".local"):
                    name = name[:-6]
                return name
            offset += rdlength
    except Exception:
        pass
    return ""


def resolve_hostname_netbios(ip: str, timeout: float = 1.5) -> str:
    """Send a NetBIOS NBSTAT request to *ip* and extract the machine name."""
    request = (
        b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(request, (ip, 137))
        data, _ = sock.recvfrom(1500)
        sock.close()
        if len(data) < 43:
            return ""
        offset = 12
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            if (length & 0xC0) == 0xC0:
                offset += 2
                break
            offset += 1 + length
        offset += 10
        if offset >= len(data):
            return ""
        num_names = data[offset]
        offset += 1
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            name_bytes = data[offset:offset + 15]
            suffix     = data[offset + 15]
            flags      = int.from_bytes(data[offset + 16:offset + 18], "big")
            offset    += 18
            if suffix == 0x00 and not (flags & 0x8000):
                name = name_bytes.decode("ascii", errors="ignore").strip()
                if name and name != "*":
                    return name
    except Exception:
        pass
    return ""


def resolve_hostname(ip: str, timeout: float = 1.0) -> str:
    """Resolve hostname: reverse DNS → mDNS → NetBIOS fallback chain."""
    # 1. Standard reverse DNS
    prev = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        name = socket.gethostbyaddr(ip)[0]
        if name:
            return name
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(prev)

    # 2. mDNS (Apple devices, Linux/Avahi, IoT with Bonjour)
    name = resolve_hostname_mdns(ip, timeout=timeout)
    if name:
        return name

    # 3. NetBIOS (Windows machines, many NAS devices)
    name = resolve_hostname_netbios(ip, timeout=timeout)
    if name:
        return name

    return ""


# ── MAC Vendor ────────────────────────────────────────────────────────────────

def get_mac_vendor(mac: str) -> str:
    """Look up device manufacturer from MAC OUI via macvendors.com."""
    if not HAS_REQUESTS or not mac or len(mac) < 8:
        return ""
    try:
        r = requests.get(
            f"https://api.macvendors.com/{mac}",
            timeout=4,
            headers={"User-Agent": "NetScanner/1.0"},
        )
        if r.status_code == 200:
            return r.text.strip()
    except Exception:
        pass
    return ""

# ── SSDP / UPnP Discovery ────────────────────────────────────────────────────

def discover_ssdp(timeout: float = 3.0) -> Dict[str, Dict]:
    """
    Broadcast a UPnP/SSDP M-SEARCH and collect device advertisements.
    Works with smart TVs, streaming sticks, smart speakers, routers, NAS boxes
    and anything else that implements UPnP/DLNA.
    Returns {ip: {"location": ..., "server": ..., "st": ...}}.
    """
    SSDP_ADDR = "239.255.255.250"
    SSDP_PORT = 1900
    m_search = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode()
    result: Dict[str, Dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        sock.sendto(m_search, (SSDP_ADDR, SSDP_PORT))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                ip   = addr[0]
                text = data.decode("utf-8", errors="replace")
                entry = result.setdefault(ip, {"location": "", "server": "", "st": ""})
                for line in text.splitlines():
                    key, _, val = line.partition(":")
                    key = key.strip().upper()
                    val = val.strip()
                    if key == "LOCATION" and not entry["location"]:
                        # full value is everything after first colon (URL has its own colons)
                        entry["location"] = line.partition(":")[2].strip()
                    elif key == "SERVER" and not entry["server"]:
                        entry["server"] = val
                    elif key == "ST" and not entry["st"]:
                        entry["st"] = val
            except socket.timeout:
                pass
            except Exception:
                pass
        sock.close()
    except Exception as exc:
        logger.warning("SSDP discovery error: %s", exc)
    return result


def fetch_upnp_info(location_url: str) -> Dict:
    """
    Fetch a UPnP device-description XML and extract useful fields.
    Returns a dict with keys: friendlyName, manufacturer, modelName,
    modelDescription, deviceType.
    """
    if not HAS_REQUESTS or not location_url:
        return {}
    try:
        r = requests.get(location_url, timeout=3, headers={"User-Agent": "NetScanner/1.0"})
        if r.status_code != 200:
            return {}
        info: Dict = {}
        for tag in ("friendlyName", "manufacturer", "modelName", "modelDescription", "deviceType"):
            m = re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", r.text, re.DOTALL | re.IGNORECASE)
            if m:
                info[tag] = m.group(1).strip()
        return info
    except Exception:
        return {}


# ── HTTP Title Grab ───────────────────────────────────────────────────────────

def grab_http_title(ip: str, port: int = 80, timeout: float = 3.0) -> str:
    """
    Connect to an HTTP port and extract the page <title>.
    Falls back to the Server header if no title is found.
    Returns an empty string on failure.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            req = (
                f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
            ).encode()
            s.send(req)
            chunks, total = [], 0
            while total < 8192:
                try:
                    chunk = s.recv(2048)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    text = b"".join(chunks).decode("utf-8", errors="replace")
                    # Stop as soon as we have seen </title> or <body
                    if "</title>" in text.lower() or "<body" in text.lower():
                        break
                except Exception:
                    break
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()
            if title:
                return title[:80]
        # Fall back to Server header
        m2 = re.search(r"^Server:\s*(.+)", raw, re.IGNORECASE | re.MULTILINE)
        if m2:
            return m2.group(1).strip()[:80]
    except Exception:
        pass
    return ""


# ── Device Classification ─────────────────────────────────────────────────────

def classify_device(
    hostname: str,
    vendor: str,
    upnp_type: str,
    upnp_name: str,
    upnp_model: str,
    open_ports: List[int],
    os_guess: str,
) -> str:
    """
    Return a simple device-type string:
    router | phone | tablet | laptop | desktop | printer | tv |
    server | nas | camera | smarthome | speaker | console | unknown
    """
    h  = hostname.lower()
    v  = vendor.lower()
    ut = upnp_type.lower()
    un = upnp_name.lower()
    um = upnp_model.lower()

    # UPnP device type — very reliable when present
    if "internetgateway"  in ut or "router" in ut:               return "router"
    if "mediarenderer"    in ut or "tv" in ut or "dlna" in ut:   return "tv"
    if "printer"          in ut:                                  return "printer"
    if any(k in ut for k in ("speaker", "audio", "zone", "sonos")):  return "speaker"
    if "nas" in ut or "storage" in ut:                           return "nas"

    # Vendor / hostname signals
    if re.search(r"router|gateway|fritz|dray|openwrt", h) or \
       re.search(r"cisco|netgear|asus|ubiquiti|tp.?link|mikrotik|draytek|edgemax", v):
        return "router"

    if re.search(r"iphone|android|pixel|galaxy|nokia|xiaomi|oneplus|huawei", h) or \
       any(k in un for k in ("iphone", "pixel", "galaxy")):
        return "phone"

    if re.search(r"\bipad\b", h) or "ipad" in un:
        return "tablet"

    if re.search(r"macbook|laptop|notebook|thinkpad|ideapad|latitude|elitebook|xps", h):
        return "laptop"

    if re.search(r"\bpc\b|desktop|workstation|imac|poweredge", h):
        return "desktop"

    if re.search(r"print|laserjet|officejet|pixma|brother|epson|ricoh|xerox", h) or \
       any(p in open_ports for p in (515, 631, 9100)):
        return "printer"

    if re.search(r"\btv\b|bravia|roku|chromecast|firetv|shield|appletv|smarttv|lgtv|samsungtv", h) or \
       re.search(r"\blg\b|sony|vizio|tclusa|hisense|philips", v) or \
       1935 in open_ports:
        return "tv"

    if re.search(r"synology|qnap|freenas|truenas|\bnas\b|drobo|buffalo|readynas", h) or \
       re.search(r"synology|qnap", v) or \
       any(p in open_ports for p in (548, 2049, 873)):
        return "nas"

    if re.search(r"server|proxmox|esxi|ubuntu|debian|centos|rhel|vmware|hyperv", h):
        return "server"

    if re.search(r"camera|cam\b|ipcam|nvr|dvr|hikvision|dahua|reolink|amcrest|axis", h) or \
       re.search(r"hikvision|dahua|axis", v) or \
       any(p in open_ports for p in (554, 8554)):
        return "camera"

    if re.search(r"echo|alexa|\bnest\b|hue|homepod|sonos|google.home|tplink.kasa|wemo|smartthings", h):
        return "speaker" if re.search(r"echo|homepod|sonos", h) else "smarthome"

    if any(p in open_ports for p in (1883, 4840, 502)):
        return "smarthome"

    if re.search(r"xbox|playstation|\bps[345]\b|nintendo|switch", h):
        return "console"

    # OS guess can help distinguish desktop vs phone
    if "windows" in os_guess.lower():
        return "desktop"
    if "linux" in os_guess.lower() and any(p in open_ports for p in (22, 80, 443, 8080)):
        return "server"

    return "unknown"


# ── Banner Grabbing ───────────────────────────────────────────────────────────

def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Connect to an open port and return the first line of the service banner."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # HTTP ports: send a minimal request to provoke a Server: header
            if port in (80, 8080, 8000, 8008, 8888, 3000, 5000, 7000, 9000, 9090):
                s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
            else:
                # FTP/SSH/SMTP/etc. push a greeting; a bare CR-LF helps others
                s.send(b"\r\n")
            raw = s.recv(512).decode("utf-8", errors="replace").strip()
            for line in raw.splitlines():
                line = line.strip()
                if line:
                    return line[:100]
    except Exception:
        pass
    return ""

# ── Port Scan ─────────────────────────────────────────────────────────────────

def scan_ports(
    ip: str,
    ports: List[int] = None,
    timeout: float = 0.5,
    banner_grab: bool = False,
) -> List[Dict]:
    """TCP connect scan. Returns open port dicts, optionally with service banners."""
    if ports is None:
        ports = DEFAULT_PORTS
    open_ports: List[Dict] = []
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) == 0:
                    entry = {
                        "port":    port,
                        "service": PORT_SERVICES.get(port, "unknown"),
                        "state":   "open",
                        "banner":  "",
                    }
                    if banner_grab:
                        entry["banner"] = grab_banner(ip, port, timeout=min(timeout * 3, 2.0))
                    open_ports.append(entry)
        except Exception:
            pass
    return open_ports


# ── Network Sweep ─────────────────────────────────────────────────────────────

def scan_network(
    subnet: str,
    preset: str = "balanced",
    on_host_found:     Optional[Callable[[Dict], None]] = None,
    on_device_updated: Optional[Callable[[Dict], None]] = None,
    on_progress:       Optional[Callable[[int, int], None]] = None,
    on_phase_change:   Optional[Callable[[str, int], None]] = None,
) -> List[Dict]:
    """
    Multi-phase network scan: host discovery then optional port scanning.

    Phase 1 — discovery: broadcast ARP warmup, ICMP ping, TCP probe, ARP sweep.
    Phase 2 — port_scan:  scan ports + grab banners per alive device
                           (only when the selected preset enables it).

    Args:
        subnet:            CIDR notation, e.g. "192.168.1.0/24".
        preset:            "fast", "balanced", or "accurate".
        on_host_found:     Called when a host is first discovered (no ports yet).
        on_device_updated: Called after a device's port scan completes.
        on_progress:       Called with (done, total) during each phase.
        on_phase_change:   Called with (phase_name, total) at phase transitions.

    Returns:
        Sorted list of host dicts.
    """
    cfg             = SCAN_PRESETS.get(preset, SCAN_PRESETS["balanced"])
    max_workers     = cfg["max_workers"]
    ping_timeout_ms = cfg["ping_timeout_ms"]
    tcp_timeout     = cfg["tcp_timeout"]
    do_ports        = cfg["scan_ports"]
    port_list       = cfg["ports"]
    port_timeout    = cfg["port_timeout"]
    do_banner       = cfg["banner_grab"]

    network  = ipaddress.ip_network(subnet, strict=False)
    all_ips  = list(network.hosts())
    total    = len(all_ips)
    found:   List[Dict] = []
    lock     = threading.Lock()
    done_ctr = [0]

    # ── Phase 1: Discovery ────────────────────────────────────────────────────
    logger.info("[%s preset] Warming up ARP cache via broadcast ping…", preset)
    # Run ARP warmup and SSDP/UPnP discovery in parallel to save time
    with ThreadPoolExecutor(max_workers=2) as _prep:
        _warmup_f = _prep.submit(_warmup_arp, subnet)
        _ssdp_f   = _prep.submit(discover_ssdp, 2.0)
    _warmup_f.result()
    ssdp_map = _ssdp_f.result()

    # Fetch UPnP device descriptions for responders that provided a location URL
    upnp_info: Dict[str, Dict] = {}
    for _sip, _sd in ssdp_map.items():
        _info: Dict = {}
        if _sd.get("location"):
            _info = fetch_upnp_info(_sd["location"])
        if not _info and _sd.get("server"):
            _info = {"server": _sd["server"]}
        if _info:
            upnp_info[_sip] = _info
    logger.info("SSDP: %d device(s) found, %d with UPnP info", len(ssdp_map), len(upnp_info))

    arp = get_arp_table()

    # Optional scapy ARP scan: seeds MAC table before ICMP sweep (needs Npcap + admin)
    if HAS_SCAPY:
        _scapy_macs = arp_scan_scapy(subnet, timeout=2.0)
        if _scapy_macs:
            arp.update(_scapy_macs)
            logger.info("Scapy ARP: %d device(s) found", len(_scapy_macs))

    logger.info("ARP cache has %d entries before sweep", len(arp))

    if on_phase_change:
        on_phase_change("discovery", total)

    def probe(ip):
        ip_str     = str(ip)
        alive, ttl = ping_host_ttl(ip_str, ping_timeout_ms)
        if not alive:
            alive = tcp_probe_alive(ip_str, timeout=tcp_timeout)
        mac = arp.get(ip_str, "")
        if alive and not mac:
            time.sleep(0.12)
            mac = get_arp_table().get(ip_str, "")
        if alive or mac:
            hostname = resolve_hostname(ip_str)
            os_guess = guess_os_from_ttl(ttl)
            upnp     = upnp_info.get(ip_str, {})
            device = {
                "ip":                ip_str,
                "mac":               mac,
                "hostname":          hostname or upnp.get("friendlyName", ""),
                "vendor":            "",
                "status":            "online" if alive else "arp-only",
                "ports":             [],
                "ttl":               ttl,
                "os_guess":          os_guess,
                "upnp_name":         upnp.get("friendlyName", ""),
                "upnp_model":        upnp.get("modelName", "") or upnp.get("server", ""),
                "upnp_manufacturer": upnp.get("manufacturer", ""),
                "upnp_type":         upnp.get("deviceType", ""),
                "device_type":       "",
                "http_title":        "",
            }
            with lock:
                found.append(device)
            if on_host_found:
                on_host_found(device)
        with lock:
            done_ctr[0] += 1
        if on_progress:
            on_progress(done_ctr[0], total)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        list(executor.map(probe, all_ips))

    # Final ARP sweep — catch devices that appeared via TCP-triggered ARP
    final_arp  = get_arp_table()
    known_ips  = {d["ip"] for d in found}
    subnet_ips = {str(h) for h in network.hosts()}
    for ip_str, mac in final_arp.items():
        if ip_str in known_ips or ip_str not in subnet_ips:
            continue
        hostname = resolve_hostname(ip_str)
        upnp_late = upnp_info.get(ip_str, {})
        device = {
            "ip":                ip_str,
            "mac":               mac,
            "hostname":          hostname or upnp_late.get("friendlyName", ""),
            "vendor":            "",
            "status":            "arp-only",
            "ports":             [],
            "ttl":               0,
            "os_guess":          "",
            "upnp_name":         upnp_late.get("friendlyName", ""),
            "upnp_model":        upnp_late.get("modelName", "") or upnp_late.get("server", ""),
            "upnp_manufacturer": upnp_late.get("manufacturer", ""),
            "upnp_type":         upnp_late.get("deviceType", ""),
            "device_type":       "",
            "http_title":        "",
        }
        with lock:
            found.append(device)
        if on_host_found:
            on_host_found(device)
        logger.info("ARP-only device added post-sweep: %s (%s)", ip_str, mac)

    # ── Phase 2: Port scan + vendor lookup ────────────────────────────────────
    if do_ports and found and port_list:
        logger.info(
            "Port scan phase: %d devices × %d ports (banners=%s)",
            len(found), len(port_list), do_banner,
        )
        if on_phase_change:
            on_phase_change("port_scan", len(found))

        port_done = [0]

        def scan_device(device: Dict):
            open_ports = scan_ports(device["ip"], port_list, port_timeout, banner_grab=do_banner)
            device["ports"] = open_ports
            port_nums = [p["port"] for p in open_ports]

            if device["mac"] and not device["vendor"]:
                device["vendor"] = get_mac_vendor(device["mac"]) or ""

            # Grab HTTP page title from first open web port
            for web_port in [80, 8080, 443, 8443, 8000, 8888, 7000, 9090, 3000, 5000]:
                if web_port in port_nums:
                    title = grab_http_title(device["ip"], web_port, timeout=3.0)
                    if title:
                        device["http_title"] = title
                    break

            # Classify device type
            device["device_type"] = classify_device(
                device.get("hostname", ""),
                device.get("vendor", "") or device.get("upnp_manufacturer", ""),
                device.get("upnp_type", ""),
                device.get("upnp_name", ""),
                device.get("upnp_model", ""),
                port_nums,
                device.get("os_guess", ""),
            )

            with lock:
                port_done[0] += 1
            if on_progress:
                on_progress(port_done[0], len(found))
            if on_device_updated:
                on_device_updated(device)

        with ThreadPoolExecutor(max_workers=min(max_workers, 20)) as executor:
            list(executor.map(scan_device, found))

    logger.info("Scan complete — %d device(s) found", len(found))
    return sorted(found, key=lambda d: ipaddress.ip_address(d["ip"]))
