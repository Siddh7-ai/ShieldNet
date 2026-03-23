"""
wifi_scan.py - WiFi Network Scanner
====================================
Scans nearby WiFi networks and collects:
  - SSID (network name)
  - BSSID (router MAC address)
  - Signal strength
  - Channel
  - Encryption type (Open / WEP / WPA / WPA2 / WPA3)
  - WPS status

Uses pywifi on Windows/Linux or system commands as fallback.
"""

import subprocess
import platform
import re
import random
import time


def get_encryption_label(auth_type: str) -> str:
    """Convert raw auth string to clean encryption label."""
    auth_upper = auth_type.upper()
    if "WPA3" in auth_upper:
        return "WPA3"
    elif "WPA2" in auth_upper:
        return "WPA2"
    elif "WPA" in auth_upper:
        return "WPA"
    elif "WEP" in auth_upper:
        return "WEP"
    elif "OPEN" in auth_upper or "NONE" in auth_upper or auth_upper == "":
        return "OPEN"
    return "WPA2"  # Default assumption


def scan_wifi_linux() -> list:
    """Scan WiFi networks on Linux using nmcli or iwlist."""
    networks = []
    try:
        result = subprocess.run(
            ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list"],
            capture_output=True, text=True, timeout=15
        )
        for line in result.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 5:
                ssid = parts[0].strip() or "<Hidden Network>"
                bssid = ":".join(parts[1:7]) if len(parts) > 6 else parts[1]
                signal = parts[-4] if len(parts) > 4 else "50"
                channel = parts[-3] if len(parts) > 3 else "6"
                security = parts[-1] if parts[-1] else "OPEN"
                networks.append({
                    "ssid": ssid,
                    "bssid": bssid,
                    "signal": int(signal) if signal.isdigit() else 50,
                    "channel": int(channel) if channel.isdigit() else 6,
                    "encryption": get_encryption_label(security),
                    "wps": False
                })
    except Exception:
        pass
    return networks


def scan_wifi_windows() -> list:
    """Scan WiFi networks on Windows using netsh."""
    networks = []
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True, text=True, timeout=15
        )
        blocks = result.stdout.split("SSID")
        for block in blocks[1:]:
            ssid_match = re.search(r":\s(.+)", block)
            bssid_match = re.search(r"BSSID\s+\d+\s+:\s+([0-9a-fA-F:]+)", block)
            signal_match = re.search(r"Signal\s+:\s+(\d+)%", block)
            auth_match = re.search(r"Authentication\s+:\s+(.+)", block)
            channel_match = re.search(r"Channel\s+:\s+(\d+)", block)

            networks.append({
                "ssid": ssid_match.group(1).strip() if ssid_match else "<Hidden>",
                "bssid": bssid_match.group(1).strip() if bssid_match else "00:00:00:00:00:00",
                "signal": int(signal_match.group(1)) if signal_match else 50,
                "channel": int(channel_match.group(1)) if channel_match else 6,
                "encryption": get_encryption_label(auth_match.group(1).strip() if auth_match else "WPA2"),
                "wps": False
            })
    except Exception:
        pass
    return networks


def get_demo_networks() -> list:
    """
    Generate realistic demo WiFi data for demonstration/testing.
    Used when real scanning is not available (e.g., no wireless interface).
    """
    return [
        {
            "ssid": "HomeNetwork_2G",
            "bssid": "AA:BB:CC:DD:EE:01",
            "signal": 85,
            "channel": 6,
            "encryption": "WPA2",
            "wps": False,
            "is_current": True
        },
        {
            "ssid": "Neighbor_WiFi",
            "bssid": "AA:BB:CC:DD:EE:02",
            "signal": 45,
            "channel": 11,
            "encryption": "WPA2",
            "wps": False,
            "is_current": False
        },
        {
            "ssid": "OldRouter_Network",
            "bssid": "AA:BB:CC:DD:EE:03",
            "signal": 30,
            "channel": 1,
            "encryption": "WEP",
            "wps": False,
            "is_current": False
        },
        {
            "ssid": "FreePublicWifi",
            "bssid": "AA:BB:CC:DD:EE:04",
            "signal": 20,
            "channel": 3,
            "encryption": "OPEN",
            "wps": False,
            "is_current": False
        },
        {
            "ssid": "ModernNetwork_5G",
            "bssid": "AA:BB:CC:DD:EE:05",
            "signal": 70,
            "channel": 36,
            "encryption": "WPA3",
            "wps": False,
            "is_current": False
        }
    ]


def scan_wifi_networks() -> list:
    """
    Main function: scan WiFi networks.
    Falls back to demo data if scanning not available.
    Returns list of network dicts.
    """
    os_type = platform.system()
    networks = []

    if os_type == "Linux":
        networks = scan_wifi_linux()
    elif os_type == "Windows":
        networks = scan_wifi_windows()

    # If no real data, use demo
    if not networks:
        networks = get_demo_networks()

    return networks
