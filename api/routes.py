"""
routes.py - Flask API Routes
==============================
All API endpoints for the ShieldNet dashboard.

Endpoints:
  GET  /api/scan         - Run full network scan
  GET  /api/networks     - Get WiFi networks only
  GET  /api/devices      - Get connected devices only
  GET  /api/score        - Get security score
  GET  /api/report       - Get full security report (JSON)
  GET  /api/report/pdf   - Download PDF security report
  GET  /api/status       - Health check
"""

import json
import sys
import os
import time
from flask import Blueprint, jsonify, request, send_file
from datetime import datetime

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.wifi_scan import scan_wifi_networks
from scanner.device_scan import scan_devices
from scanner.vulnerability_check import run_all_checks
from scanner.security_score import calculate_score
from ai_advisor.recommendation_engine import generate_recommendations
from reports.pdf_report import generate_pdf_report

api_bp = Blueprint("api", __name__)

# Cache to avoid rescanning too frequently
_scan_cache = {
    "data": None,
    "timestamp": 0,
    "ttl": 60  # 60 second cache
}


def get_cached_or_scan():
    """Return cached scan data or run a fresh scan."""
    now = time.time()
    if _scan_cache["data"] and (now - _scan_cache["timestamp"]) < _scan_cache["ttl"]:
        return _scan_cache["data"]

    # Run fresh scan
    networks = scan_wifi_networks()
    devices = scan_devices()
    vulnerabilities = run_all_checks(networks, devices)
    score_data = calculate_score(networks, devices, vulnerabilities)
    recommendations = generate_recommendations(
        networks, devices, vulnerabilities, score_data["score"]
    )

    result = {
        "timestamp": datetime.now().isoformat(),
        "networks": networks,
        "devices": devices,
        "vulnerabilities": vulnerabilities,
        "score": score_data,
        "recommendations": recommendations,
    }

    _scan_cache["data"] = result
    _scan_cache["timestamp"] = now
    return result


@api_bp.route("/status")
def status():
    """Health check endpoint."""
    return jsonify({
        "status": "online",
        "app": "ShieldNet",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    })


@api_bp.route("/scan")
def full_scan():
    """
    Run a full network security scan.
    Returns networks, devices, vulnerabilities, score, and recommendations.
    """
    force = request.args.get("force", "false").lower() == "true"
    if force:
        _scan_cache["timestamp"] = 0  # Invalidate cache

    try:
        data = get_cached_or_scan()
        return jsonify({"success": True, "data": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@api_bp.route("/networks")
def get_networks():
    """Get nearby WiFi networks."""
    try:
        networks = scan_wifi_networks()
        return jsonify({"success": True, "data": networks, "count": len(networks)})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@api_bp.route("/devices")
def get_devices():
    """Get devices connected to local network."""
    try:
        devices = scan_devices()
        suspicious = [d for d in devices if d.get("is_suspicious")]
        return jsonify({
            "success": True,
            "data": devices,
            "count": len(devices),
            "suspicious_count": len(suspicious)
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@api_bp.route("/score")
def get_score():
    """Get current security score."""
    try:
        data = get_cached_or_scan()
        return jsonify({"success": True, "data": data["score"]})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@api_bp.route("/report")
def get_report():
    """Get full security report as JSON."""
    try:
        data = get_cached_or_scan()
        return jsonify({"success": True, "data": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@api_bp.route("/report/pdf")
def download_pdf():
    """Generate and download PDF security report."""
    try:
        data = get_cached_or_scan()
        pdf_path = generate_pdf_report(data)
        return send_file(
            pdf_path,
            as_attachment=True,
            download_name=f"ShieldNet_Security_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            mimetype="application/pdf"
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500
