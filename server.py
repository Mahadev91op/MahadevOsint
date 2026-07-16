import os
import sys
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

# Add project root to python path to ensure core imports work
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mahadevosint.core.phone import analyze_phone_number
from mahadevosint.core.ip import analyze_ip_address
from mahadevosint.core.domain import analyze_domain
from mahadevosint.core.url import analyze_url
from mahadevosint.core.email import analyze_email
from mahadevosint.core.hash_tools import crack_hash_tool, calculate_text_hashes, verify_hash, compare_hashes
from mahadevosint.database.connection import SessionLocal
from mahadevosint.database.repository import HistoryRepository
from mahadevosint.config.settings import settings

STATIC_DIR = Path(__file__).resolve().parent / "static"

def log_search_to_db(module: str, target: str, data: dict):
    db = SessionLocal()
    repo = HistoryRepository(db)
    try:
        country_code = data.get("country_code") or data.get("ssl", {}).get("country_code")
        domain_name = data.get("domain") or (data.get("parsed", {}).get("hostname") if module == "url" else None)
        repo.add_record(
            module_name=module,
            query_target=target,
            results=data,
            status="success" if data.get("success", True) else "failed",
            country_code=country_code,
            domain_name=domain_name
        )
    except Exception as e:
        print(f"Failed to log search history: {e}")
    finally:
        db.close()

class OSINTDashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress logging to console for cleaner UI logs
        pass

    def do_GET(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query = urllib.parse.parse_qs(parsed_url.query)

        # REST API Routes
        if path.startswith("/api/"):
            self.handle_api_requests(path, query)
            return

        # Static Files Routing
        if path == "/":
            path = "/index.html"

        file_path = STATIC_DIR / path.lstrip("/")
        
        # Security: Prevent Directory Traversal
        if not file_path.resolve().is_relative_to(STATIC_DIR.resolve()):
            self.send_error(403, "Access Denied")
            return

        if file_path.exists() and file_path.is_file():
            self.serve_static_file(file_path)
        else:
            self.send_error(404, "File Not Found")

    def handle_api_requests(self, path, query):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        response_data = {"success": False, "error": "Endpoint not found"}

        try:
            target = query.get("target", [""])[0].strip()

            if path == "/api/phone":
                region = query.get("region", ["US"])[0].strip()
                if target:
                    res = analyze_phone_number(target, region)
                    if res.get("success"):
                        log_search_to_db("phone", target, res)
                    response_data = res
                else:
                    response_data = {"success": False, "error": "Target parameter is required"}

            elif path == "/api/ip":
                scan_ports = query.get("scan_ports", ["false"])[0].lower() == "true"
                if target:
                    res = analyze_ip_address(target, scan_ports=scan_ports)
                    if res.get("success"):
                        log_search_to_db("ip", target, res)
                    response_data = res
                else:
                    response_data = {"success": False, "error": "Target parameter is required"}

            elif path == "/api/domain":
                scan_subdomains = query.get("scan_subdomains", ["false"])[0].lower() == "true"
                if target:
                    res = analyze_domain(target, scan_subdomains=scan_subdomains)
                    if res.get("success"):
                        log_search_to_db("domain", target, res)
                    response_data = res
                else:
                    response_data = {"success": False, "error": "Target parameter is required"}

            elif path == "/api/url":
                if target:
                    res = analyze_url(target)
                    if res.get("success"):
                        log_search_to_db("url", target, res)
                    response_data = res
                else:
                    response_data = {"success": False, "error": "Target parameter is required"}

            elif path == "/api/email":
                if target:
                    res = analyze_email(target)
                    if res.get("success"):
                        log_search_to_db("email", target, res)
                    response_data = res
                else:
                    response_data = {"success": False, "error": "Target parameter is required"}

            elif path == "/api/hash/calculate":
                if target:
                    response_data = {"success": True, "results": calculate_text_hashes(target)}
                else:
                    response_data = {"success": False, "error": "Target text is required"}

            elif path == "/api/hash/crack":
                if target:
                    response_data = crack_hash_tool(target)
                else:
                    response_data = {"success": False, "error": "Target hash signature is required"}

            elif path == "/api/history":
                db = SessionLocal()
                repo = HistoryRepository(db)
                try:
                    records = repo.get_records(limit=25)
                    response_data = {
                        "success": True,
                        "records": [
                            {
                                "id": r.id,
                                "module": r.module_name,
                                "target": r.query_target,
                                "status": r.status,
                                "timestamp": r.created_at.isoformat() if r.created_at else ""
                            } for r in records
                        ]
                    }
                finally:
                    db.close()

            elif path == "/api/stats":
                import platform
                db = SessionLocal()
                repo = HistoryRepository(db)
                try:
                    tot = repo.get_total_searches()
                    module_counts = repo.get_module_stats()
                    p_loaded = len(plugin_manager.plugins.keys())
                    response_data = {
                        "success": True,
                        "total_searches": tot,
                        "module_stats": module_counts,
                        "theme": settings.theme,
                        "db_path": settings.db_url.replace("sqlite:///", ""),
                        "os": f"{platform.system()} {platform.release()}",
                        "plugins": p_loaded
                    }
                finally:
                    db.close()

        except Exception as e:
            response_data = {"success": False, "error": str(e)}

        self.wfile.write(json.dumps(response_data).encode("utf-8"))

    def serve_static_file(self, file_path):
        mime_types = {
            ".html": "text/html",
            ".css": "text/css",
            ".js": "application/javascript",
            ".json": "application/json",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".svg": "image/svg+xml"
        }
        
        ext = file_path.suffix.lower()
        content_type = mime_types.get(ext, "application/octet-stream")

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.end_headers()

        with open(file_path, "rb") as f:
            self.wfile.write(f.read())

def run_server():
    import os
    port = int(os.environ.get("PORT", 8000))
    STATIC_DIR.mkdir(exist_ok=True)
    server_address = ("", port)
    httpd = HTTPServer(server_address, OSINTDashboardHandler)
    print(f"[+] OSINT Cyber Deck Web Dashboard serving at: http://localhost:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[-] Shutting down dashboard server...")
        httpd.server_close()

if __name__ == "__main__":
    run_server()
