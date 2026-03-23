"""
security_score.py - WiFi Security Score Calculator
====================================================
Calculates an overall security score from 0-100 based on:

  ENCRYPTION SCORE (base):
    Open network   = 0 pts
    WEP            = 20 pts
    WPA            = 50 pts
    WPA2           = 80 pts
    WPA3           = 100 pts

  PENALTIES:
    WPS enabled         = -20 pts
    Unknown device      = -10 pts each (max -30)
    Critical vuln       = -15 pts each
    High vuln           = -10 pts each
    Medium vuln         = -5 pts each
    Weak password risk  = -10 pts

  BONUS:
    WPA3 used           = +5 pts
    No unknown devices  = +5 pts
    No WPS              = +5 pts

Final score is clamped to 0-100.
"""

from typing import Dict, List, Tuple


# Encryption type → base score
ENCRYPTION_SCORES = {
    "WPA3": 100,
    "WPA2": 80,
    "WPA": 50,
    "WEP": 20,
    "OPEN": 0,
}

# Severity → penalty points
SEVERITY_PENALTIES = {
    "critical": 15,
    "high": 10,
    "medium": 5,
    "low": 2,
}


def get_score_label(score: int) -> Dict:
    """Return a human-friendly label and color for a score."""
    if score >= 85:
        return {"label": "Excellent", "color": "#00d68f", "emoji": "🛡️", "grade": "A"}
    elif score >= 70:
        return {"label": "Good", "color": "#0095f6", "emoji": "✅", "grade": "B"}
    elif score >= 55:
        return {"label": "Fair", "color": "#f5a623", "emoji": "⚠️", "grade": "C"}
    elif score >= 35:
        return {"label": "Poor", "color": "#f4644e", "emoji": "🔓", "grade": "D"}
    else:
        return {"label": "Critical", "color": "#ff3b30", "emoji": "🚨", "grade": "F"}


def calculate_score(networks: list, devices: list, vulnerabilities: list) -> Dict:
    """
    Calculate the overall security score and return detailed breakdown.

    Returns:
        dict with keys: score, label, color, emoji, grade, breakdown, penalties, bonuses
    """
    score = 0
    breakdown = []
    penalties = []
    bonuses = []

    # ── 1. Encryption Base Score ───────────────────────────────────────────
    current_network = next((n for n in networks if n.get("is_current")), None)
    if not current_network and networks:
        current_network = networks[0]

    if current_network:
        enc = current_network.get("encryption", "WPA2")
        enc_score = ENCRYPTION_SCORES.get(enc, 50)
        score += enc_score
        breakdown.append({
            "category": "Encryption Type",
            "detail": f"{enc} encryption",
            "points": f"+{enc_score}",
            "positive": enc_score >= 70
        })
    else:
        score += 50  # Default assumption

    # ── 2. WPS Penalty ────────────────────────────────────────────────────
    wps_enabled = any(n.get("wps", False) for n in networks)
    if wps_enabled:
        score -= 20
        penalties.append({
            "reason": "WPS Enabled",
            "points": -20,
            "detail": "WPS button/PIN is active — removes 20 points"
        })
    else:
        score += 5
        bonuses.append({
            "reason": "WPS Disabled",
            "points": +5,
            "detail": "No WPS vulnerability detected"
        })

    # ── 3. Unknown Devices Penalty ────────────────────────────────────────
    suspicious = [d for d in devices if d.get("is_suspicious", False)]
    suspicious_penalty = min(len(suspicious) * 10, 30)  # Max -30
    if suspicious_penalty > 0:
        score -= suspicious_penalty
        penalties.append({
            "reason": f"{len(suspicious)} Unknown Device(s)",
            "points": -suspicious_penalty,
            "detail": f"{len(suspicious)} unrecognized device(s) on network"
        })
    else:
        score += 5
        bonuses.append({
            "reason": "All Devices Recognized",
            "points": +5,
            "detail": "No suspicious devices detected"
        })

    # ── 4. Vulnerability Penalties ────────────────────────────────────────
    for vuln in vulnerabilities:
        # Skip device-level vulns already counted
        if vuln["id"].startswith("VULN_UNKNOWN_DEVICE"):
            continue
        # Skip password risk (separate category)
        if vuln["id"] == "VULN_WEAK_PASSWORD_RISK":
            score -= 10
            penalties.append({
                "reason": "Weak Password Risk",
                "points": -10,
                "detail": "Password strength cannot be verified"
            })
            continue

        penalty = SEVERITY_PENALTIES.get(vuln["severity"], 5)
        score -= penalty
        penalties.append({
            "reason": vuln["title"],
            "points": -penalty,
            "detail": f"{vuln['severity'].title()} severity vulnerability"
        })

    # ── 5. WPA3 Bonus ─────────────────────────────────────────────────────
    if current_network and current_network.get("encryption") == "WPA3":
        score += 5
        bonuses.append({
            "reason": "WPA3 Encryption",
            "points": +5,
            "detail": "Using the latest encryption standard"
        })

    # ── 6. Clamp score 0-100 ─────────────────────────────────────────────
    score = max(0, min(100, score))

    label_info = get_score_label(score)

    return {
        "score": score,
        "label": label_info["label"],
        "color": label_info["color"],
        "emoji": label_info["emoji"],
        "grade": label_info["grade"],
        "breakdown": breakdown,
        "penalties": penalties,
        "bonuses": bonuses,
        "total_devices": len(devices),
        "suspicious_count": len(suspicious),
        "vuln_count": len(vulnerabilities),
        "critical_count": sum(1 for v in vulnerabilities if v["severity"] == "critical"),
        "high_count": sum(1 for v in vulnerabilities if v["severity"] == "high"),
        "medium_count": sum(1 for v in vulnerabilities if v["severity"] == "medium"),
    }
