"""
pdf_report.py - Professional PDF Security Report Generator
============================================================
Generates a branded PDF security report with:
  - ShieldNet logo and watermark
  - Executive summary
  - Security score with visual gauge
  - Network details
  - Device inventory
  - Vulnerability analysis (plain language)
  - AI recommendations
  - Simple explanations for non-technical users
"""

import os
import sys
import tempfile
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm, cm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.pdfgen import canvas
from reportlab.graphics.shapes import Drawing, Circle, String, Rect, Line
from reportlab.graphics import renderPDF


# ── Brand Colors ──────────────────────────────────────────────────────────────
BRAND_DARK = colors.HexColor("#0a0e1a")
BRAND_BLUE = colors.HexColor("#00d4ff")
BRAND_CYAN = colors.HexColor("#00f5c8")
BRAND_WHITE = colors.white
BRAND_LIGHT_BG = colors.HexColor("#f0f4ff")
BRAND_SECTION = colors.HexColor("#e8f0fe")

COLOR_CRITICAL = colors.HexColor("#ff3b30")
COLOR_HIGH = colors.HexColor("#f4644e")
COLOR_MEDIUM = colors.HexColor("#f5a623")
COLOR_LOW = colors.HexColor("#0095f6")
COLOR_OK = colors.HexColor("#00d68f")

SEVERITY_COLORS = {
    "critical": COLOR_CRITICAL,
    "high": COLOR_HIGH,
    "medium": COLOR_MEDIUM,
    "low": COLOR_LOW,
}


def get_score_color(score):
    if score >= 85: return COLOR_OK
    elif score >= 70: return colors.HexColor("#0095f6")
    elif score >= 55: return COLOR_MEDIUM
    elif score >= 35: return COLOR_HIGH
    return COLOR_CRITICAL


class WatermarkCanvas(canvas.Canvas):
    """Custom canvas that adds a watermark and header/footer to every page."""

    def __init__(self, *args, **kwargs):
        self.page_count = kwargs.pop("page_count", 10)
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_watermark(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_watermark(self, total_pages):
        self.saveState()
        page_width, page_height = A4

        # ── Top header bar ────────────────────────────────────────────────
        self.setFillColor(BRAND_DARK)
        self.rect(0, page_height - 18*mm, page_width, 18*mm, fill=1, stroke=0)

        self.setFillColor(BRAND_BLUE)
        self.setFont("Helvetica-Bold", 11)
        self.drawString(15*mm, page_height - 11*mm, "ShieldNet")
        self.setFont("Helvetica", 9)
        self.setFillColor(colors.HexColor("#aaaacc"))
        self.drawRightString(page_width - 15*mm, page_height - 11*mm, "Home WiFi Vulnerability Tester")

        # ── Bottom footer ─────────────────────────────────────────────────
        self.setFillColor(BRAND_DARK)
        self.rect(0, 0, page_width, 12*mm, fill=1, stroke=0)

        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#aaaacc"))
        self.drawString(15*mm, 4*mm, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | ShieldNet v1.0")

        page_num = self._pageNumber
        self.drawRightString(page_width - 15*mm, 4*mm, f"Page {page_num} of {total_pages}")

        self.restoreState()


def build_styles():
    """Create custom paragraph styles."""
    styles = getSampleStyleSheet()

    custom = {
        "title": ParagraphStyle("title",
            fontSize=28, fontName="Helvetica-Bold",
            textColor=BRAND_DARK, alignment=TA_CENTER, spaceAfter=4),

        "subtitle": ParagraphStyle("subtitle",
            fontSize=13, fontName="Helvetica",
            textColor=colors.HexColor("#444466"), alignment=TA_CENTER, spaceAfter=12),

        "section_header": ParagraphStyle("section_header",
            fontSize=15, fontName="Helvetica-Bold",
            textColor=BRAND_DARK, spaceBefore=14, spaceAfter=6,
            borderPadding=(0, 0, 4, 0)),

        "subsection": ParagraphStyle("subsection",
            fontSize=12, fontName="Helvetica-Bold",
            textColor=colors.HexColor("#222244"), spaceBefore=8, spaceAfter=4),

        "body": ParagraphStyle("body",
            fontSize=10, fontName="Helvetica",
            textColor=colors.HexColor("#333355"), spaceAfter=4,
            leading=15, alignment=TA_JUSTIFY),

        "body_small": ParagraphStyle("body_small",
            fontSize=9, fontName="Helvetica",
            textColor=colors.HexColor("#555577"), spaceAfter=3, leading=13),

        "label_bold": ParagraphStyle("label_bold",
            fontSize=10, fontName="Helvetica-Bold",
            textColor=BRAND_DARK, spaceAfter=2),

        "step": ParagraphStyle("step",
            fontSize=9, fontName="Helvetica",
            textColor=colors.HexColor("#333355"), spaceAfter=3, leading=14,
            leftIndent=12),

        "callout": ParagraphStyle("callout",
            fontSize=10, fontName="Helvetica-BoldOblique",
            textColor=colors.HexColor("#003366"), spaceAfter=6, leading=15,
            backColor=colors.HexColor("#e8f4fd"),
            borderPadding=(6, 8, 6, 8)),

        "tag_critical": ParagraphStyle("tag_critical",
            fontSize=8, fontName="Helvetica-Bold",
            textColor=colors.white, backColor=COLOR_CRITICAL,
            alignment=TA_CENTER),
    }
    return custom


def score_table(score_val, label, color):
    """Build a visual score display table."""
    score_color = get_score_color(score_val)

    data = [[
        Paragraph(f'<font size="42" color="{score_color.hexval()}"><b>{score_val}</b></font>', 
                  ParagraphStyle("sc", alignment=TA_CENTER, fontName="Helvetica-Bold")),
        Paragraph("/100", ParagraphStyle("sc2", fontSize=18, textColor=colors.HexColor("#888899"),
                                          fontName="Helvetica", alignment=TA_LEFT)),
        Paragraph(f'<font size="18" color="{score_color.hexval()}"><b>{label}</b></font>',
                  ParagraphStyle("sc3", alignment=TA_CENTER, fontName="Helvetica-Bold")),
    ]]

    t = Table(data, colWidths=[55*mm, 25*mm, 70*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BRAND_LIGHT_BG),
        ("ROUNDEDCORNERS", [8]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 14),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    return t


def section_bar(text, styles):
    """Colored section header bar."""
    data = [[Paragraph(f"<b>{text}</b>", ParagraphStyle("sh",
        fontSize=13, fontName="Helvetica-Bold",
        textColor=BRAND_WHITE, alignment=TA_LEFT))]]
    t = Table(data, colWidths=[165*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BRAND_DARK),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
    ]))
    return t


def generate_pdf_report(scan_data: dict) -> str:
    """
    Generate a full professional PDF security report.
    Returns path to the generated PDF file.
    """
    output_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "reports",
        f"ShieldNet_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    styles = build_styles()
    story = []
    page_w, page_h = A4
    usable_width = 165 * mm

    networks = scan_data.get("networks", [])
    devices = scan_data.get("devices", [])
    vulnerabilities = scan_data.get("vulnerabilities", [])
    score_data = scan_data.get("score", {})
    recommendations = scan_data.get("recommendations", {})

    score_val = score_data.get("score", 0)
    score_label = score_data.get("label", "Unknown")

    # ─────────────────────────────────────────────────────────────────────────
    # COVER PAGE
    # ─────────────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 20*mm))

    # Logo / Title area
    story.append(Paragraph("🛡️ ShieldNet", ParagraphStyle("logo",
        fontSize=36, fontName="Helvetica-Bold", textColor=BRAND_DARK,
        alignment=TA_CENTER, spaceAfter=6)))

    story.append(Paragraph("HOME WIFI VULNERABILITY TESTER",
        ParagraphStyle("product", fontSize=13, fontName="Helvetica",
        textColor=colors.HexColor("#5566aa"), alignment=TA_CENTER, spaceAfter=4)))

    story.append(HRFlowable(width=usable_width, thickness=2,
        color=BRAND_BLUE, spaceAfter=14))

    story.append(Paragraph("Security Assessment Report",
        ParagraphStyle("report_title", fontSize=22, fontName="Helvetica-Bold",
        textColor=BRAND_DARK, alignment=TA_CENTER, spaceAfter=4)))

    story.append(Paragraph(f"Generated on {datetime.now().strftime('%B %d, %Y at %H:%M')}",
        ParagraphStyle("date_sub", fontSize=11, fontName="Helvetica",
        textColor=colors.HexColor("#888899"), alignment=TA_CENTER, spaceAfter=20)))

    # Score summary box
    story.append(score_table(score_val, f"{score_label} Security", get_score_color(score_val)))
    story.append(Spacer(1, 10*mm))

    # Quick stats row
    stat_data = [[
        Paragraph(f"<b>{len(networks)}</b>\nNetworks\nScanned",
            ParagraphStyle("stat", fontSize=11, alignment=TA_CENTER)),
        Paragraph(f"<b>{len(devices)}</b>\nDevices\nDetected",
            ParagraphStyle("stat", fontSize=11, alignment=TA_CENTER)),
        Paragraph(f"<b>{len(vulnerabilities)}</b>\nVulnerabilities\nFound",
            ParagraphStyle("stat", fontSize=11, alignment=TA_CENTER)),
        Paragraph(f"<b>{recommendations.get('total_recommendations', 0)}</b>\nFixes\nRecommended",
            ParagraphStyle("stat", fontSize=11, alignment=TA_CENTER)),
    ]]
    stat_table = Table(stat_data, colWidths=[40*mm]*4)
    stat_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BRAND_SECTION),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#c0ccff")),
        ("LINEBEFORE", (1, 0), (-1, -1), 1, colors.HexColor("#c0ccff")),
    ]))
    story.append(stat_table)
    story.append(Spacer(1, 8*mm))

    # Disclaimer / intro paragraph
    story.append(Paragraph(
        "This report was generated by ShieldNet, an open-source home network security tool. "
        "It analyzes your WiFi network's security settings, connected devices, and potential vulnerabilities. "
        "All findings are explained in simple, plain language so anyone can understand and act on them.",
        styles["body"]
    ))

    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 1: HOW TO READ THIS REPORT
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("📖  Section 1: How to Read This Report", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph("What is this report?", styles["subsection"]))
    story.append(Paragraph(
        "This is your Home WiFi Security Report. It tells you how safe your home internet connection is, "
        "what problems were found, and how to fix them — in simple, everyday language. You do NOT need to "
        "be a technical expert to understand and act on this report.",
        styles["body"]
    ))

    story.append(Paragraph("Understanding the Security Score", styles["subsection"]))
    score_explain = [
        ["Score Range", "What It Means", "Action Needed"],
        ["85 – 100", "🛡️ Excellent — Your network is very well protected", "Optional improvements only"],
        ["70 – 84", "✅ Good — Strong security with minor issues", "Fix high-priority items"],
        ["55 – 69", "⚠️ Fair — Some risks present", "Address soon (within a week)"],
        ["35 – 54", "🔓 Poor — Multiple security weaknesses", "Fix immediately"],
        ["0 – 34", "🚨 Critical — Serious vulnerabilities", "Fix TODAY — urgent"],
    ]
    score_tbl = Table(score_explain, colWidths=[30*mm, 85*mm, 50*mm])
    score_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BRAND_WHITE, BRAND_LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#ccccdd")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(score_tbl)
    story.append(Spacer(1, 6))

    story.append(Paragraph("Understanding Severity Levels", styles["subsection"]))
    story.append(Paragraph(
        "Each vulnerability found is rated by severity. Here is what each level means:",
        styles["body"]
    ))

    sev_data = [
        ["🔴 CRITICAL", "Fix immediately! This is an open door for attackers. Your data may already be at risk."],
        ["🟠 HIGH", "Fix this week. A significant vulnerability that attackers actively exploit."],
        ["🟡 MEDIUM", "Fix when possible. A weakness that could be exploited in some circumstances."],
        ["🔵 LOW", "Minor issue. Good practice to fix, but lower risk."],
    ]
    sev_tbl = Table(sev_data, colWidths=[35*mm, 130*mm])
    sev_tbl.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [BRAND_WHITE, BRAND_LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#ccccdd")),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
    ]))
    story.append(sev_tbl)
    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 2: SECURITY SCORE BREAKDOWN
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("📊  Section 2: Your Security Score Breakdown", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph(f"Your Security Score: {score_val}/100 — {score_label}",
        styles["subsection"]))

    story.append(Paragraph(
        f"Your current security score is <b>{score_val} out of 100</b>. "
        f"The grade is <b>{score_data.get('grade', 'N/A')}</b> ({score_label}). "
        "Here is exactly how this score was calculated:",
        styles["body"]
    ))

    # Score breakdown table
    breakdown_rows = [["Category", "Detail", "Points"]]
    for item in score_data.get("breakdown", []):
        breakdown_rows.append([
            item["category"],
            item["detail"],
            item["points"]
        ])
    for item in score_data.get("bonuses", []):
        breakdown_rows.append([
            "✅ Bonus",
            item["reason"],
            f"+{item['points']}"
        ])
    for item in score_data.get("penalties", []):
        breakdown_rows.append([
            "❌ Penalty",
            item["reason"],
            str(item["points"])
        ])
    breakdown_rows.append(["", "FINAL SCORE", f"{score_val}/100"])

    bkd_tbl = Table(breakdown_rows, colWidths=[40*mm, 95*mm, 30*mm])
    bkd_style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -2), [BRAND_WHITE, BRAND_LIGHT_BG]),
        ("BACKGROUND", (0, -1), (-1, -1), BRAND_DARK),
        ("TEXTCOLOR", (0, -1), (-1, -1), BRAND_WHITE),
        ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#ccccdd")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("ALIGN", (2, 0), (2, -1), "CENTER"),
    ])
    bkd_tbl.setStyle(bkd_style)
    story.append(bkd_tbl)
    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 3: WIFI NETWORKS
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("📡  Section 3: WiFi Networks Detected", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph("What is this section?", styles["subsection"]))
    story.append(Paragraph(
        "This section shows all WiFi networks that ShieldNet detected in your area. "
        "Your own network is highlighted. The most important thing to check here is the "
        "<b>Encryption Type</b> — this tells you how protected your WiFi password and internet traffic is.",
        styles["body"]
    ))

    story.append(Paragraph("Encryption types explained:", styles["label_bold"]))
    story.append(Paragraph("• <b>WPA3</b> = Best (most modern, strongest protection)", styles["step"]))
    story.append(Paragraph("• <b>WPA2</b> = Good (industry standard, widely used)", styles["step"]))
    story.append(Paragraph("• <b>WPA</b> = Weak (outdated, has known vulnerabilities)", styles["step"]))
    story.append(Paragraph("• <b>WEP</b> = Dangerous (crackable in minutes, do not use)", styles["step"]))
    story.append(Paragraph("• <b>OPEN</b> = No protection (anyone can connect)", styles["step"]))
    story.append(Spacer(1, 6))

    net_rows = [["Network Name (SSID)", "Encryption", "Signal", "Channel", "WPS", "Status"]]
    for net in networks:
        enc = net.get("encryption", "WPA2")
        enc_color = {
            "WPA3": "#00d68f", "WPA2": "#0095f6", "WPA": "#f5a623",
            "WEP": "#ff3b30", "OPEN": "#ff3b30"
        }.get(enc, "#333333")
        is_current = net.get("is_current", False)
        row = [
            f"{'★ ' if is_current else ''}{net.get('ssid', 'Unknown')}",
            enc,
            f"{net.get('signal', 0)}%",
            f"Ch {net.get('channel', '?')}",
            "⚠️ ON" if net.get("wps") else "✅ OFF",
            "YOUR NETWORK" if is_current else "Nearby"
        ]
        net_rows.append(row)

    net_tbl = Table(net_rows, colWidths=[55*mm, 22*mm, 17*mm, 17*mm, 20*mm, 34*mm])
    net_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BRAND_WHITE, BRAND_LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#ccccdd")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(net_tbl)
    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 4: CONNECTED DEVICES
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("🔌  Section 4: Devices Connected to Your Network", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph("What is this section?", styles["subsection"]))
    story.append(Paragraph(
        "This section shows every device that is currently connected to your home WiFi network. "
        "Each device is identified by its <b>IP address</b> (its network location), "
        "<b>MAC address</b> (its unique hardware ID), and the <b>manufacturer</b> of the device. "
        "Devices marked with ⚠️ could not be identified — check if they belong to someone in your household.",
        styles["body"]
    ))

    dev_rows = [["IP Address", "Device Type", "Manufacturer", "MAC Address", "Status"]]
    for dev in devices:
        status = "⚠️ UNKNOWN" if dev.get("is_suspicious") else ("📡 Router" if dev.get("is_router") else "✅ Known")
        dev_rows.append([
            dev.get("ip", "N/A"),
            dev.get("device_type", "Unknown"),
            dev.get("manufacturer", "Unknown"),
            dev.get("mac", "N/A"),
            status
        ])

    dev_tbl = Table(dev_rows, colWidths=[30*mm, 38*mm, 38*mm, 38*mm, 21*mm])
    dev_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BRAND_WHITE, BRAND_LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#ccccdd")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(dev_tbl)
    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 5: VULNERABILITIES
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("🔍  Section 5: Vulnerabilities Found", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph("What is this section?", styles["subsection"]))
    story.append(Paragraph(
        "A vulnerability is a weakness in your network that an attacker could potentially exploit. "
        "This section lists every problem found, explains what it means in simple language, "
        "tells you what could go wrong if not fixed, and gives you step-by-step instructions to fix it.",
        styles["body"]
    ))

    if not vulnerabilities:
        story.append(Paragraph(
            "✅ No vulnerabilities were detected! Your network appears to be well-configured.",
            styles["callout"]
        ))
    else:
        for i, vuln in enumerate(vulnerabilities, 1):
            sev = vuln.get("severity", "medium")
            sev_color = SEVERITY_COLORS.get(sev, COLOR_MEDIUM)

            # Vulnerability header
            header_data = [[
                Paragraph(f"<b>#{i} — {vuln['title']}</b>",
                    ParagraphStyle("vh", fontSize=11, fontName="Helvetica-Bold",
                    textColor=BRAND_WHITE)),
                Paragraph(f"<b>{sev.upper()}</b>",
                    ParagraphStyle("vs", fontSize=9, fontName="Helvetica-Bold",
                    textColor=BRAND_WHITE, alignment=TA_RIGHT)),
            ]]
            h_tbl = Table(header_data, colWidths=[130*mm, 35*mm])
            h_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (0, -1), 10),
                ("RIGHTPADDING", (-1, 0), (-1, -1), 10),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))
            story.append(h_tbl)

            # Vulnerability details
            details_data = [
                [Paragraph("<b>What does this mean?</b>", styles["label_bold"]),
                 Paragraph(vuln.get("description", ""), styles["body"])],
                [Paragraph("<b>What could happen?</b>", styles["label_bold"]),
                 Paragraph(vuln.get("impact", ""), styles["body"])],
                [Paragraph("<b>How to fix it:</b>", styles["label_bold"]),
                 Paragraph(vuln.get("fix", ""), styles["body"])],
            ]
            det_tbl = Table(details_data, colWidths=[35*mm, 130*mm])
            det_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), BRAND_LIGHT_BG),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ddddee")),
            ]))
            story.append(det_tbl)
            story.append(Spacer(1, 6))

    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 6: AI RECOMMENDATIONS
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("🤖  Section 6: AI Security Advisor Recommendations", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph("What is this section?", styles["subsection"]))
    story.append(Paragraph(
        "The ShieldNet AI Advisor analyzed all the scan results and generated these personalized "
        "recommendations just for your network. They are organized by priority — start with "
        "the <b>Immediate Actions</b> first, then work through the others at your own pace.",
        styles["body"]
    ))

    story.append(Paragraph(recommendations.get("summary", ""), styles["callout"]))
    story.append(Spacer(1, 6))

    def render_recommendations(recs, priority_label, color):
        if not recs:
            return
        story.append(Paragraph(priority_label, ParagraphStyle("pri",
            fontSize=12, fontName="Helvetica-Bold",
            textColor=color, spaceBefore=10, spaceAfter=4)))

        for rec in recs:
            story.append(Paragraph(
                f"{rec.get('icon', '•')} {rec['title']}",
                ParagraphStyle("rt", fontSize=11, fontName="Helvetica-Bold",
                textColor=BRAND_DARK, spaceBefore=6, spaceAfter=2)
            ))
            story.append(Paragraph(
                f"<b>Why this matters:</b> {rec.get('why_it_matters', '')}",
                styles["body"]
            ))
            story.append(Paragraph(
                f"⏱ Estimated time: <b>{rec.get('time_estimate', '?')}</b>  |  "
                f"Difficulty: <b>{rec.get('difficulty', '?')}</b>",
                styles["body_small"]
            ))
            story.append(Paragraph("<b>Step-by-step instructions:</b>", styles["label_bold"]))
            for j, step in enumerate(rec.get("steps", []), 1):
                story.append(Paragraph(f"{j}. {step}", styles["step"]))
            story.append(Spacer(1, 4))

    render_recommendations(
        recommendations.get("immediate_actions", []),
        "🔴 IMMEDIATE ACTIONS — Do These Today",
        COLOR_CRITICAL
    )
    render_recommendations(
        recommendations.get("soon_actions", []),
        "🟡 DO THESE SOON — Within the Next Week",
        COLOR_MEDIUM
    )
    render_recommendations(
        recommendations.get("optional_tips", []),
        "🔵 OPTIONAL IMPROVEMENTS",
        COLOR_LOW
    )

    story.append(PageBreak())

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 7: GLOSSARY
    # ─────────────────────────────────────────────────────────────────────────
    story.append(section_bar("📚  Section 7: Glossary — Technical Terms Explained", styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph(
        "If any technical terms in this report are unfamiliar, here is a plain-language glossary:",
        styles["body"]
    ))

    glossary = [
        ("WiFi / WLAN", "Your wireless home internet network. The signal that lets devices connect without cables."),
        ("Router", "The box that connects your home to the internet and manages your WiFi. Usually provided by your ISP."),
        ("SSID", "The name of your WiFi network — the one you see when searching for WiFi on your phone."),
        ("BSSID / MAC Address", "A unique hardware ID for your router or device. Like a fingerprint for network equipment."),
        ("Encryption", "A way to scramble your internet traffic so others cannot read it. Think of it as a secret code."),
        ("WPA2 / WPA3", "Modern WiFi encryption standards. WPA3 is the newest and strongest."),
        ("WEP", "An old, broken encryption standard from 1997. Anyone can crack it in minutes."),
        ("WPS", "A feature for easy device connection. Has a security flaw that can bypass your password."),
        ("IP Address", "A number (like 192.168.1.5) that identifies a device on your network. Like a house number."),
        ("Vulnerability", "A weakness in your network setup that could allow unauthorized access."),
        ("ARP Scan", "A method to discover all devices connected to your local network."),
        ("Firewall", "A security system that blocks unauthorized network traffic."),
        ("Firmware", "The internal software that runs on your router. Should be kept updated."),
        ("OUI / MAC Prefix", "The first part of a MAC address that identifies the device manufacturer."),
    ]

    for term, definition in glossary:
        story.append(Paragraph(
            f"<b>{term}</b> — {definition}",
            styles["body_small"]
        ))

    # Final note
    story.append(Spacer(1, 10*mm))
    story.append(HRFlowable(width=usable_width, thickness=1, color=BRAND_BLUE))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "This report was generated by ShieldNet v1.0 — Open Source Home Network Security Tool. "
        "For more information, visit our GitHub repository. "
        "Always keep this report confidential and secure.",
        ParagraphStyle("final", fontSize=8, fontName="Helvetica",
        textColor=colors.HexColor("#999999"), alignment=TA_CENTER)
    ))

    # ─────────────────────────────────────────────────────────────────────────
    # BUILD PDF
    # ─────────────────────────────────────────────────────────────────────────
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=22*mm,
        rightMargin=22*mm,
        topMargin=22*mm,
        bottomMargin=16*mm,
        title="ShieldNet Security Report",
        author="ShieldNet v1.0",
        subject="Home WiFi Vulnerability Assessment",
    )

    doc.build(story, canvasmaker=WatermarkCanvas)
    return output_path
