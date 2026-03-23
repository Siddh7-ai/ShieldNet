"""
recommendation_engine.py - WiFi Security AI Advisor
=====================================================
Generates personalized, plain-language security recommendations
based on detected vulnerabilities and network conditions.

Each recommendation includes:
  - priority: immediate / soon / optional
  - title: clear action title
  - steps: numbered how-to instructions
  - difficulty: easy / medium / advanced
  - time_estimate: how long it takes
  - why_it_matters: simple explanation for non-technical users
"""

from typing import List, Dict


def generate_recommendations(
    networks: list,
    devices: list,
    vulnerabilities: list,
    score: int
) -> Dict:
    """
    Analyze all security data and generate prioritized recommendations.
    Returns a dict with immediate_actions, soon_actions, optional_tips, and summary.
    """
    immediate = []
    soon = []
    optional = []

    vuln_ids = {v["id"] for v in vulnerabilities}
    current_net = next((n for n in networks if n.get("is_current")), None)
    enc = current_net.get("encryption", "WPA2") if current_net else "WPA2"

    # ── CRITICAL: Open Network ─────────────────────────────────────────────
    if "VULN_OPEN_NETWORK" in vuln_ids:
        immediate.append({
            "priority": "immediate",
            "icon": "🔐",
            "title": "Set a WiFi Password RIGHT NOW",
            "why_it_matters": "Your WiFi has NO password. This means your neighbor, anyone in your building, or someone in a car outside can connect to your network, see your devices, and potentially steal your personal information.",
            "difficulty": "Easy",
            "time_estimate": "5 minutes",
            "steps": [
                "Open a web browser and type 192.168.1.1 (or 192.168.0.1) in the address bar",
                "Log in with your router's admin username/password (often 'admin' / 'admin')",
                "Look for 'Wireless Settings' or 'WiFi Settings'",
                "Set Security Type to 'WPA2-PSK' or 'WPA3'",
                "Create a strong password (at least 12 characters) — example: BlueSky!House2024",
                "Save the settings and reconnect your devices with the new password"
            ]
        })

    # ── CRITICAL: WEP Encryption ──────────────────────────────────────────
    if "VULN_WEP_ENCRYPTION" in vuln_ids:
        immediate.append({
            "priority": "immediate",
            "icon": "🔄",
            "title": "Upgrade from WEP to WPA2 (Your Encryption is Broken)",
            "why_it_matters": "WEP is like using a lock that anyone can pick in 5 minutes. It was safe in 2001, but today any teenager with a YouTube tutorial can crack it. Your network might already be compromised.",
            "difficulty": "Easy",
            "time_estimate": "10 minutes",
            "steps": [
                "Go to 192.168.1.1 in your browser and log into your router",
                "Find 'Wireless' or 'WiFi Security' settings",
                "Change 'Security Mode' from WEP to WPA2-AES or WPA3",
                "Set a new strong password (at least 12 characters)",
                "Save and reconnect all your devices"
            ]
        })

    # ── HIGH: WPS Enabled ─────────────────────────────────────────────────
    if "VULN_WPS_ENABLED" in vuln_ids:
        soon.append({
            "priority": "soon",
            "icon": "📵",
            "title": "Disable WPS (WiFi Protected Setup)",
            "why_it_matters": "WPS is a feature that lets you connect devices with a physical button or 8-digit PIN. The problem is that this PIN can be cracked automatically, bypassing your WiFi password completely. You probably never use this feature anyway.",
            "difficulty": "Easy",
            "time_estimate": "3 minutes",
            "steps": [
                "Log into your router at 192.168.1.1",
                "Go to 'Advanced Wireless Settings' or 'WPS Settings'",
                "Find 'WPS Enable' or 'WiFi Protected Setup'",
                "Toggle it to OFF or Disabled",
                "Save the settings — no reboot needed"
            ]
        })

    # ── HIGH: WPA (not WPA2) ──────────────────────────────────────────────
    if "VULN_WPA_ENCRYPTION" in vuln_ids:
        soon.append({
            "priority": "soon",
            "icon": "⬆️",
            "title": "Upgrade WiFi Encryption from WPA to WPA2",
            "why_it_matters": "WPA (original) has known weaknesses that modern computers can exploit. WPA2 is significantly stronger and your router almost certainly supports it.",
            "difficulty": "Easy",
            "time_estimate": "5 minutes",
            "steps": [
                "Log into router at 192.168.1.1",
                "Navigate to Wireless Settings → Security",
                "Change from WPA-TKIP to WPA2-AES",
                "Save and reconnect your devices"
            ]
        })

    # ── MEDIUM: Unknown Devices ───────────────────────────────────────────
    suspicious_devices = [d for d in devices if d.get("is_suspicious", False)]
    if suspicious_devices:
        soon.append({
            "priority": "soon",
            "icon": "🕵️",
            "title": f"Investigate {len(suspicious_devices)} Unknown Device(s) on Your Network",
            "why_it_matters": f"There are {len(suspicious_devices)} device(s) connected to your WiFi that we cannot identify. These could be your own devices we don't recognize, OR they could be unauthorized users (neighbors stealing your WiFi or worse).",
            "difficulty": "Easy",
            "time_estimate": "10 minutes",
            "steps": [
                "Check all devices in your home that use WiFi (phones, tablets, laptops, smart TVs, game consoles, smart speakers)",
                "Compare their IP addresses against the unknown ones in your device list",
                f"Unknown IPs: {', '.join(d['ip'] for d in suspicious_devices[:3])}",
                "If you cannot identify a device, change your WiFi password immediately",
                "After changing the password, only reconnect devices you trust",
                "Consider enabling MAC address filtering in your router for extra protection"
            ]
        })

    # ── MEDIUM: Password Strength ─────────────────────────────────────────
    if "VULN_WEAK_PASSWORD_RISK" in vuln_ids:
        soon.append({
            "priority": "soon",
            "icon": "🔑",
            "title": "Check and Strengthen Your WiFi Password",
            "why_it_matters": "Even WPA2 encryption can be bypassed with a weak password. Hackers use lists of millions of common passwords to try against your network offline, without you ever knowing.",
            "difficulty": "Easy",
            "time_estimate": "5 minutes",
            "steps": [
                "A strong WiFi password should be AT LEAST 12 characters long",
                "Use a MIX of: uppercase letters, lowercase letters, numbers, and symbols (!@#$)",
                "AVOID: your name, address, birthday, phone number, or common words",
                "GOOD example: BlueCloud#Mountain2024!",
                "Go to router settings (192.168.1.1) → Wireless → Change Password",
                "Update the password on all your devices afterward"
            ]
        })

    # ── MEDIUM: Default Router Credentials ───────────────────────────────
    if "VULN_DEFAULT_ROUTER_CREDENTIALS" in vuln_ids:
        soon.append({
            "priority": "soon",
            "icon": "🔒",
            "title": "Change Your Router Admin Password",
            "why_it_matters": "Most routers ship with default login credentials (username: admin, password: admin or password). If you never changed it, anyone on your network can take full control of your router settings.",
            "difficulty": "Easy",
            "time_estimate": "5 minutes",
            "steps": [
                "Go to 192.168.1.1 and log in with current credentials",
                "Look for 'Administration', 'System', or 'Account Settings'",
                "Find 'Change Admin Password'",
                "Set a NEW strong password (different from your WiFi password)",
                "Write it down and store it somewhere safe",
                "Log out and confirm new password works"
            ]
        })

    # ── OPTIONAL: WPA3 Upgrade ────────────────────────────────────────────
    if enc == "WPA2":
        optional.append({
            "priority": "optional",
            "icon": "🚀",
            "title": "Consider Upgrading to WPA3 Encryption",
            "why_it_matters": "WPA3 is the latest WiFi security standard (2018). It's even more secure than WPA2 and protects you even if your password is leaked. If your router and devices support it, it's worth enabling.",
            "difficulty": "Easy",
            "time_estimate": "5 minutes",
            "steps": [
                "Log into your router settings at 192.168.1.1",
                "Go to Wireless Security settings",
                "Look for 'WPA3' or 'WPA2/WPA3 Mixed Mode' option",
                "If available, select WPA3 or WPA2/WPA3",
                "If not available, consider buying a newer router that supports WPA3"
            ]
        })

    # ── OPTIONAL: Guest Network ───────────────────────────────────────────
    optional.append({
        "priority": "optional",
        "icon": "📶",
        "title": "Create a Separate Guest WiFi Network",
        "why_it_matters": "When friends, family, or service workers visit and need WiFi, giving them your main password is risky. A guest network keeps visitors isolated from your personal devices and files.",
        "difficulty": "Medium",
        "time_estimate": "10 minutes",
        "steps": [
            "Log into router settings → look for 'Guest Network' or 'Guest WiFi'",
            "Enable a guest network with a separate, simpler password",
            "Make sure 'Client Isolation' is enabled (prevents guests accessing your devices)",
            "Give guests only the guest WiFi password, never your main one"
        ]
    })

    # ── OPTIONAL: Firmware Update ──────────────────────────────────────────
    optional.append({
        "priority": "optional",
        "icon": "🔄",
        "title": "Update Your Router's Firmware",
        "why_it_matters": "Router manufacturers release security updates to fix vulnerabilities. An outdated router might have known security holes that hackers specifically target.",
        "difficulty": "Medium",
        "time_estimate": "15-30 minutes",
        "steps": [
            "Log into your router admin panel at 192.168.1.1",
            "Find 'Administration' → 'Firmware Update' or 'Software Update'",
            "Click 'Check for Updates' — if available, download and install",
            "The router will restart automatically — this is normal",
            "If no auto-update option, visit the router manufacturer's website and search for your model"
        ]
    })

    # ── Summary message based on score ────────────────────────────────────
    if score >= 85:
        summary = "🎉 Great news! Your home network is well-secured. There are a few optional improvements you could make, but you're doing better than most home networks."
    elif score >= 70:
        summary = "✅ Your network has decent security, but there are some issues worth fixing. Address the recommended actions to significantly improve your protection."
    elif score >= 55:
        summary = "⚠️ Your network has several security concerns. Some of these could expose your devices and personal data to risk. Please take action on the priority items."
    elif score >= 35:
        summary = "🔓 Your network security needs attention. Multiple vulnerabilities were detected that could put your privacy and devices at risk. Take action soon."
    else:
        summary = "🚨 URGENT: Your network has critical security issues that need immediate attention. Your devices and personal data may already be at risk."

    return {
        "summary": summary,
        "score": score,
        "immediate_actions": immediate,
        "soon_actions": soon,
        "optional_tips": optional,
        "total_recommendations": len(immediate) + len(soon) + len(optional)
    }
