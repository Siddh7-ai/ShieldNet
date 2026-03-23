"""
╔══════════════════════════════════════════════════════════════╗
║           HOME WIFI VULNERABILITY TESTER                     ║
║           ShieldNet - Home Network Security Assistant        ║
║           Version 1.0.0 | Open Source                       ║
╚══════════════════════════════════════════════════════════════╝

Run: python app.py
Dashboard: http://localhost:5000
"""

import os
import sys
import webbrowser
import threading
import time
from flask import Flask
from api.routes import api_bp

app = Flask(
    __name__,
    static_folder="web_dashboard",
    template_folder="web_dashboard"
)

# Register API blueprint
app.register_blueprint(api_bp, url_prefix="/api")

# Serve the main dashboard
from flask import send_from_directory

@app.route("/")
def index():
    return send_from_directory("web_dashboard", "index.html")

@app.route("/<path:path>")
def static_files(path):
    return send_from_directory("web_dashboard", path)


def open_browser():
    """Auto-open browser after server starts"""
    time.sleep(1.5)
    webbrowser.open("http://localhost:5000")


if __name__ == "__main__":
    print("\n" + "="*60)
    print("  🛡️  ShieldNet - Home WiFi Vulnerability Tester")
    print("  📡  Starting security dashboard...")
    print("  🌐  Open: http://localhost:5000")
    print("="*60 + "\n")

    # Open browser automatically
    threading.Thread(target=open_browser, daemon=True).start()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        use_reloader=False
    )
