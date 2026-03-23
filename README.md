# 🛡️ ShieldNet — Home WiFi Vulnerability Tester

> **A professional, AI-powered home network security scanner with a stunning 3D dashboard.**  
> Designed for home users and beginners — no security expertise required.

![ShieldNet Dashboard](https://img.shields.io/badge/Status-Active-00d4ff?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-2.3+-green?style=for-the-badge&logo=flask)
![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 📡 **WiFi Scanner** | Detects all nearby networks with encryption type, signal strength, WPS status |
| 🔌 **Device Detector** | Identifies every device on your LAN with manufacturer lookup |
| 🕵️ **Suspicious Device Detector** | Flags unknown/unrecognized devices with ⚠️ alerts |
| 🔍 **Vulnerability Analyzer** | Detects WEP, open networks, WPS, weak passwords, default credentials |
| 📊 **Security Score** | 0–100 score with letter grade (A–F) and detailed breakdown |
| 🤖 **AI Security Advisor** | Personalized, plain-language fix recommendations |
| 📄 **PDF Report Generator** | Professional PDF with logo, watermark, glossary, and explanations |
| 🎨 **3D Dashboard** | Stunning sci-fi UI with particle animation, 3D cards, neon glow |

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/shieldnet.git
cd shieldnet

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run ShieldNet
python app.py

# 4. Open browser
# http://localhost:5000
```

That's it! The dashboard opens automatically.

---

## 📊 Security Score System

```
Encryption Base Score:
  WPA3  = 100 pts  ✅ Best
  WPA2  =  80 pts  ✅ Good  
  WPA   =  50 pts  ⚠️ Outdated
  WEP   =  20 pts  🔴 Broken
  OPEN  =   0 pts  🚨 Danger

Penalties:
  WPS Enabled         = -20 pts
  Unknown Device      = -10 pts each
  Weak Password Risk  = -10 pts
  Critical Vuln       = -15 pts

Bonuses:
  WPA3 Used           = +5 pts
  No Unknown Devices  = +5 pts
  WPS Disabled        = +5 pts
```

---

## 🔍 Vulnerabilities Detected

- **Open Network** — No password, anyone can connect
- **WEP Encryption** — Crackable in minutes, extremely dangerous
- **WPA (old)** — Known weaknesses, upgrade to WPA2
- **WPS Enabled** — PIN bypass vulnerability (Pixie Dust attack)
- **Unknown Devices** — Unrecognized hardware on your network
- **Default Router Credentials** — Admin panel with default password
- **Weak Password Risk** — Password strength advisory

---

## 📄 PDF Report Features

The generated PDF includes:
- 🛡️ **ShieldNet branded cover** with security score
- 💧 **Professional watermark** on every page
- 📖 **"How to Read This Report"** section — beginner friendly
- 📊 **Score breakdown** with visual explanation
- 📡 **Network analysis** table
- 🔌 **Device inventory** with manufacturer
- 🔍 **Vulnerability deep-dive** — plain language explanations
- 🤖 **AI recommendations** with step-by-step fix instructions
- 📚 **Glossary** of technical terms

---

## 🗂️ Project Structure

```
shieldnet/
├── scanner/
│   ├── wifi_scan.py          # WiFi network discovery
│   ├── device_scan.py        # LAN device scanner (ARP)
│   ├── vulnerability_check.py # Vulnerability analyzer
│   └── security_score.py     # Score calculator
├── ai_advisor/
│   └── recommendation_engine.py # AI recommendations
├── api/
│   └── routes.py             # Flask API endpoints
├── web_dashboard/
│   └── index.html            # 3D dashboard (HTML/CSS/JS)
├── reports/
│   └── pdf_report.py         # PDF generator
├── app.py                    # Entry point
├── requirements.txt
└── README.md
```

---

## 🔐 Ethics & Legal

ShieldNet is designed for **ethical, legal, defensive use only**:

- ✅ Scans only your own network
- ✅ Passive detection — no active attacks
- ✅ No password cracking or brute force
- ✅ No data sent to external servers
- ✅ 100% offline / local operation

---

## 📦 Requirements

- Python 3.8+
- Flask
- ReportLab (PDF generation)
- Optional: nmap, arp-scan (for real scanning on Linux)

---

## 🤝 Contributing

Pull requests welcome! See CONTRIBUTING.md.

---

## 📜 License

MIT License — free for personal and commercial use.

---

*Built with ❤️ for home users who deserve enterprise-level security insights.*
