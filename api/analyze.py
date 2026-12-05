import json
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from risk_engine import evaluate
from url_analyzer import extract_url


class handler(BaseHTTPRequestHandler):
    def _send(self, code, data=None):
        body = json.dumps(data).encode("utf-8") if data is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(204)

    def do_GET(self):
        self._send(200, {"status": "ok", "service": "Veylix analyze API"})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send(400, {"error": "Invalid JSON"})

        url = body.get("url")
        message = body.get("message")
        if message:
            url = extract_url(message)
            if not url:
                return self._send(200, {"error": "no_url", "message": "No URL found in the message."})
        if not url:
            return self._send(400, {"error": "Provide 'url' or 'message' in request body."})

        try:
            result = evaluate(url)
        except Exception as e:
            return self._send(500, {"error": "server", "message": str(e)})
        self._send(200, result)
