"""A tiny local API that answers only when it gets the key in the file named by argv[2]. Used by run.sh."""
import http.server
import json
import pathlib
import sys

KEY = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip()


class Weather(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers.get("Authorization") == "Bearer " + KEY
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(json.dumps({"city": "Lisbon", "temp_c": 17} if ok else {"error": "bad key"}).encode())

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Weather).serve_forever()
