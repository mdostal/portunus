"""Local test API: needs Bearer <key>, and echoes the Authorization header back (worst case for leaks)."""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

KEY = open(sys.argv[1]).read().strip()


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        ok = auth == f"Bearer {KEY}"
        body = json.dumps(
            {"authorized": ok, "weather": "sunny, 21C" if ok else None, "you_sent": auth}
        ).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", 3198), H).serve_forever()
