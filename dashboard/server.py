import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from storage.database import (
    get_alerts_for_source,
    get_dashboard_stats,
    get_incident,
    get_recent_alerts,
    get_recent_dns_queries,
    get_recent_incidents,
    get_recent_packets,
    initialize_database,
    update_incident_status,
)


TEMPLATE_PATH = Path(__file__).parent / "templates" / "index.html"


class DashboardRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the Network Monitor web dashboard."""

    def log_message(self, format, *args):
        # Suppress per-request access logs so live sniffer output stays readable.
        return

    def _send_json(self, status_code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status_code, html_bytes):
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(html_bytes)

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path in ("/", "/index.html"):
            if not TEMPLATE_PATH.exists():
                self._send_json(404, {"error": "Dashboard template not found"})
                return
            self._send_html(200, TEMPLATE_PATH.read_bytes())
            return

        if parsed.path == "/api/overview":
            params = parse_qs(parsed.query)
            try:
                limit = int(params.get("limit", ["50"])[0])
            except ValueError:
                limit = 50
            limit = max(1, min(limit, 200))

            try:
                payload = {
                    "stats": get_dashboard_stats(),
                    "incidents": get_recent_incidents(limit),
                    "alerts": get_recent_alerts(limit),
                    "dns_queries": get_recent_dns_queries(limit),
                    "packets": get_recent_packets(limit),
                }
                self._send_json(200, payload)
            except Exception as error:
                self._send_json(500, {"error": str(error)})
            return

        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "incidents":
            try:
                incident_id = int(parts[2])
            except ValueError:
                self._send_json(400, {"error": "Invalid incident ID"})
                return

            incident = get_incident(incident_id)
            if not incident:
                self._send_json(404, {"error": "Incident not found"})
                return

            related = get_alerts_for_source(incident.get("source_ip")) if incident.get("source_ip") else []
            self._send_json(200, {"incident": incident, "related_alerts": related})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.split("/") if p]

        # Expected: /api/incidents/<id>/status
        if (
            len(parts) == 4
            and parts[0] == "api"
            and parts[1] == "incidents"
            and parts[3] == "status"
        ):
            try:
                incident_id = int(parts[2])
            except ValueError:
                self._send_json(400, {"error": "Invalid incident ID"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                content_length = 0

            raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return

            new_status = data.get("status")
            try:
                updated = update_incident_status(incident_id, new_status)
            except ValueError as error:
                self._send_json(400, {"error": str(error)})
                return
            except Exception as error:
                self._send_json(500, {"error": str(error)})
                return

            if not updated:
                self._send_json(404, {"error": "Incident not found"})
                return

            self._send_json(200, {"id": incident_id, "status": new_status})
            return

        self._send_json(404, {"error": "Not found"})


def start_dashboard(host="0.0.0.0", port=8080, background=False):
    """
    Start the web dashboard HTTP server.

    When background=True, runs in a daemon thread and returns the server instance.
    """
    initialize_database()
    server = ThreadingHTTPServer((host, port), DashboardRequestHandler)

    if background:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server

    print(f"[*] Dashboard running at http://127.0.0.1:{port} (bound to {host}:{port})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard stopped.")
    finally:
        server.server_close()

    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network Monitor Web Dashboard")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    args = parser.parse_args()
    start_dashboard(host=args.host, port=args.port, background=False)
