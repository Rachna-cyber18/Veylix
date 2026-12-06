"""
VEYLIX — URL Analysis API Endpoint
====================================
Vercel Serverless Function (Python)

Endpoint:  POST /api/analyze
Payload:   { "message": "https://example.com" }
Response:  { "url", "score", "level", "reasons" }

This is the server-side API that the frontend calls.
It uses the risk_engine module for analysis.
"""

import json
from http.server import BaseHTTPRequestHandler

# Import the risk engine from the same directory
from api.risk_engine import analyze


class handler(BaseHTTPRequestHandler):
    """Vercel serverless function handler."""

    def do_POST(self):
        """Handle POST requests — analyze a URL."""
        try:
            # Read request body
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            data = json.loads(body) if body else {}

            message = data.get('message', '').strip()

            if not message:
                self._send_json(400, {
                    'error': 'No URL provided',
                    'message': 'Please provide a URL to analyze.'
                })
                return

            # Run the analysis
            result = analyze(message)

            self._send_json(200, result)

        except json.JSONDecodeError:
            self._send_json(400, {
                'error': 'Invalid JSON',
                'message': 'Request body must be valid JSON.'
            })
        except Exception as e:
            self._send_json(500, {
                'error': 'Server error',
                'message': str(e)
            })

    def do_GET(self):
        """Handle GET requests — health check."""
        self._send_json(200, {
            'status': 'ok',
            'service': 'Veylix URL Threat Detection API',
            'version': '1.0.0',
            'endpoints': {
                'POST /api/analyze': 'Analyze a URL for threats'
            }
        })

    def do_OPTIONS(self):
        """Handle CORS preflight."""
        self.send_response(200)
        self._set_cors_headers()
        self.end_headers()

    def _send_json(self, status: int, data: dict):
        """Send a JSON response."""
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self._set_cors_headers()
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def _set_cors_headers(self):
        """Set CORS headers for cross-origin requests."""
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
