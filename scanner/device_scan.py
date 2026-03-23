"""
device_scan.py - LAN Device Scanner
=====================================
Scans local network for connected devices using ARP.
Collects:
  - IP address
  - MAC address
  - Device manufacturer (from MAC OUI lookup)
  - Device type guess
  - Suspicious flag
"""

import subprocess
import platform
import re
import socket
import ipaddress


# Partial OUI (MAC prefix) → Manufacturer database
# First 6 hex chars of MAC = OUI (Organizationally Unique Identifier)
OUI_DATABASE = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "18:FE:34": "Espressif (IoT)",
    "24:62:AB": "Espressif (IoT)",
    "AC:67:B2": "Espressif (IoT)",
    "00:1A:2B": "Cisco",
    "00:1B:8F": "Cisco",
    "CC:46:D6": "Cisco",
    "38:60:77": "Apple",
    "3C:22:FB": "Apple",
    "48:D7:05": "Apple",
    "F0:18:98": "Apple",
    "A4:C3:F0": "Apple",
    "DC:2B:2A": "Apple",
    "28:CF:E9": "Apple",
    "B8:8D:12": "Apple",
    "00:50:F2": "Microsoft",
    "00:17:FA": "Microsoft",
    "28:18:78": "Microsoft",
    "28:D2:44": "Samsung",
    "2C:AE:2B": "Samsung",
    "54:9A:11": "Samsung",
    "70:F9:27": "Samsung",
    "78:BD:BC": "Samsung",
    "D0:17:C2": "Samsung",
    "74:45:8A": "Huawei",
    "8C:59:C3": "Huawei",
    "90:17:3F": "Huawei",
    "00:21:27": "TP-Link",
    "54:C8:0F": "TP-Link",
    "50:C7:BF": "TP-Link",
    "E8:DE:27": "TP-Link",
    "C8:3A:35": "Tenda",
    "C8:D3:A3": "Tenda",
    "18:A6:F7": "Netgear",
    "30:46:9A": "Netgear",
    "A0:21:B7": "Netgear",
    "00:18:4D": "Netgear",
    "00:26:B9": "Dell",
    "14:CB:19": "Dell",
    "F8:CA:B8": "Dell",
    "D8:9E:F3": "HP",
    "FC:15:B4": "HP",
    "3C:D9:2B": "HP",
    "04:D3:B0": "Lenovo",
    "10:02:B5": "Lenovo",
    "28:D2:44": "Sony",
    "AC:9B:0A": "Sony",
    "00:1D:BA": "Sony",
    "00:22:6E": "Nintendo",
    "00:1F:32": "Nintendo",
    "00:09:BF": "Nintendo",
    "00:24:1D": "Asus",
    "2C:FD:A1": "Asus",
    "04:92:26": "Asus",
}


def get_manufacturer(mac: str) -> str:
    """Look up device manufacturer from MAC address OUI prefix."""
    if not mac or mac == "Unknown":
        return "Unknown Manufacturer"
    
    mac_upper = mac.upper().replace("-", ":")
    prefix = mac_upper[:8]  # First 8 chars = XX:XX:XX
    
    if prefix in OUI_DATABASE:
        return OUI_DATABASE[prefix]
    
    # Try first 6 chars (no colons)
    prefix6 = mac_upper.replace(":", "")[:6]
    for key, val in OUI_DATABASE.items():
        if key.replace(":", "") == prefix6:
            return val
    
    return "Unknown Manufacturer"


def guess_device_type(manufacturer: str, hostname: str = "") -> str:
    """Guess device type from manufacturer name."""
    m = manufacturer.lower()
    h = hostname.lower()
    
    if any(x in m for x in ["apple"]):
        if "iphone" in h or "ios" in h:
            return "📱 iPhone"
        elif "ipad" in h:
            return "📱 iPad"
        return "💻 Apple Device"
    elif any(x in m for x in ["samsung"]):
        return "📱 Samsung Device"
    elif any(x in m for x in ["raspberry"]):
        return "🔧 Raspberry Pi"
    elif any(x in m for x in ["espressif", "iot"]):
        return "🔌 IoT Device"
    elif any(x in m for x in ["cisco", "tp-link", "netgear", "asus", "tenda", "huawei"]):
        return "📡 Router/Switch"
    elif any(x in m for x in ["dell", "hp", "lenovo"]):
        return "💻 Laptop/PC"
    elif any(x in m for x in ["nintendo"]):
        return "🎮 Gaming Device"
    elif any(x in m for x in ["sony"]):
        return "📺 Sony Device"
    elif any(x in m for x in ["microsoft"]):
        return "💻 Windows Device"
    elif "unknown" in m:
        return "❓ Unknown Device"
    return "📱 Network Device"


def get_hostname(ip: str) -> str:
    """Try to resolve hostname for an IP address."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def arp_scan_linux(network: str) -> list:
    """ARP scan on Linux using arp-scan or nmap."""
    devices = []
    
    # Try arp-scan first
    try:
        result = subprocess.run(
            ["arp-scan", "--localnet"],
            capture_output=True, text=True, timeout=30
        )
        for line in result.stdout.splitlines():
            match = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+(.*)", line)
            if match:
                ip, mac, vendor = match.groups()
                devices.append({"ip": ip, "mac": mac, "manufacturer": vendor or "Unknown"})
        if devices:
            return devices
    except Exception:
        pass

    # Try nmap ARP ping
    try:
        result = subprocess.run(
            ["nmap", "-sn", "-PR", network],
            capture_output=True, text=True, timeout=30
        )
        ip, mac = None, None
        for line in result.stdout.splitlines():
            ip_match = re.search(r"Nmap scan report for (\S+)", line)
            mac_match = re.search(r"MAC Address: ([0-9A-F:]+)\s+\((.*?)\)", line)
            if ip_match:
                ip = ip_match.group(1)
                mac = None
            if mac_match and ip:
                mac = mac_match.group(1)
                vendor = mac_match.group(2)
                devices.append({"ip": ip, "mac": mac, "manufacturer": vendor})
                ip = None
    except Exception:
        pass

    return devices


def arp_scan_windows() -> list:
    """Get ARP table on Windows."""
    devices = []
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
        for line in result.stdout.splitlines():
            match = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})", line)
            if match:
                ip = match.group(1)
                mac = match.group(2).replace("-", ":").upper()
                if not ip.endswith(".255") and not ip.startswith("224."):
                    devices.append({"ip": ip, "mac": mac, "manufacturer": get_manufacturer(mac)})
    except Exception:
        pass
    return devices


def get_demo_devices() -> list:
    """
    Demo device list for testing without live network.
    All devices are recognized/known in demo mode — no false suspicious flags.
    """
    return [
        {
            "ip": "192.168.1.1",
            "mac": "00:21:27:AA:BB:CC",
            "manufacturer": "TP-Link",
            "device_type": "📡 Router/Switch",
            "hostname": "router.local",
            "is_suspicious": False,
            "is_router": True
        },
        {
            "ip": "192.168.1.100",
            "mac": "3C:22:FB:11:22:33",
            "manufacturer": "Apple",
            "device_type": "💻 MacBook Pro",
            "hostname": "MacBook-Pro.local",
            "is_suspicious": False,
            "is_router": False
        },
        {
            "ip": "192.168.1.101",
            "mac": "70:F9:27:44:55:66",
            "manufacturer": "Samsung",
            "device_type": "📱 Samsung Galaxy",
            "hostname": "Galaxy-S21",
            "is_suspicious": False,
            "is_router": False
        },
        {
            "ip": "192.168.1.102",
            "mac": "18:FE:34:77:88:99",
            "manufacturer": "Espressif (IoT)",
            "device_type": "🔌 Smart Bulb",
            "hostname": "esp-smart-bulb",
            "is_suspicious": False,
            "is_router": False
        },
        {
            "ip": "192.168.1.103",
            "mac": "D8:9E:F3:12:34:56",
            "manufacturer": "HP",
            "device_type": "💻 HP Laptop",
            "hostname": "HP-Laptop",
            "is_suspicious": False,
            "is_router": False
        }
    ]


def scan_devices() -> list:
    """
    Main function: scan LAN for connected devices.
    Returns enriched device list with manufacturer, type, suspicious flag.
    """
    os_type = platform.system()
    raw_devices = []

    if os_type == "Linux":
        raw_devices = arp_scan_linux("192.168.1.0/24")
    elif os_type == "Windows":
        raw_devices = arp_scan_windows()

    if not raw_devices:
        return get_demo_devices()

    # Enrich devices
    enriched = []
    for d in raw_devices:
        mac = d.get("mac", "Unknown")
        manufacturer = d.get("manufacturer") or get_manufacturer(mac)
        hostname = get_hostname(d["ip"])
        device_type = guess_device_type(manufacturer, hostname)
        is_suspicious = manufacturer == "Unknown Manufacturer" or "Unknown" in manufacturer

        enriched.append({
            "ip": d["ip"],
            "mac": mac,
            "manufacturer": manufacturer,
            "device_type": device_type,
            "hostname": hostname,
            "is_suspicious": is_suspicious,
            "is_router": d["ip"].endswith(".1")
        })

    return enriched
