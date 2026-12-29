"""A one-time page on this computer that shows an authenticator setup key
as a QR code (GH #362), for a terminal that cannot draw one.

It listens on 127.0.0.1 only, at a path with 128 random bits in it that is
shown only in the owner's terminal. Opening the page shows nothing secret,
so a browser that fetches it ahead of time uses nothing up; the key is shown
after pressing a button on it, once, and then the page is gone. Nothing is
written to disk, nothing is logged, and the browser is told not to keep it.
"""
from __future__ import annotations

import base64
import hmac
import html
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable, Optional

from . import qr

PAGE_SECONDS = 600


def _group(secret: str) -> str:
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


_STYLE = """
body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;
color:#111;background:#fff}
code,.key{font-family:ui-monospace,monospace}
.key{font-size:1.3rem;letter-spacing:.05em;user-select:all}
.qr{width:16rem;height:16rem;image-rendering:pixelated;border:1px solid #ddd}
.hint{background:#eef6ff;border-left:4px solid #3b82f6;padding:.5rem 1rem}
button{font-size:1rem;padding:.5rem 1rem}
"""

_SCRIPT = """
if (window.PublicKeyCredential &&
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) {
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then(function (ok) {
    if (ok) document.getElementById("passkey").hidden = false;
  });
}
"""

_PASSKEY_HINT = """
<p id="passkey" class="hint" hidden>This computer can keep a passkey (Touch ID,
Windows Hello or a password manager). A passkey is enough to approve in Human Review,
so you may not need an authenticator at all: close this page, type <code>skip</code>
in the terminal, and run <code>portunus passkey enroll-code --person &lt;you&gt;</code>
instead.</p>
"""


class _QuietServer(HTTPServer):
    def handle_error(self, request, client_address):
        """A broken request is dropped silently: the default prints a
        traceback to the terminal the key is on."""


class SetupPage:
    """Serve the setup key once. `run()` blocks until it was shown, the page
    was closed, or time ran out, and returns which."""

    def __init__(self, uri: str, secret: str, seconds: int = PAGE_SECONDS,
                 on_event: Optional[Callable[[str], None]] = None):
        self._uri, self._secret = uri, secret
        self._token = secrets.token_hex(16)
        self._nonce = secrets.token_urlsafe(16)
        self._deadline = time.monotonic() + seconds
        self._on_event = on_event or (lambda _msg: None)
        self.outcome = ""
        page = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 5     # a client that stalls cannot hold the page open
            server_version = "portunus"
            sys_version = ""

            def log_message(self, *_args):     # never log: the path is the key to the page
                pass

            def do_GET(self):
                page._get(self)

            def do_POST(self):
                page._post(self)

        self._server = _QuietServer(("127.0.0.1", 0), Handler)
        self._server.timeout = 0.5
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/{self._token}"

    # --- requests -----------------------------------------------------------

    def _ours(self, req) -> bool:
        host = req.headers.get("Host", "")
        path = req.path.split("?", 1)[0]
        return (host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")
                and hmac.compare_digest(path.encode(), f"/{self._token}".encode()))

    def _send(self, req, status: int, body: str) -> None:
        data = body.encode("utf-8")
        req.send_response(status)
        req.send_header("Content-Type", "text/html; charset=utf-8")
        req.send_header("Content-Length", str(len(data)))
        req.send_header("Cache-Control", "no-store")
        req.send_header("Pragma", "no-cache")
        req.send_header("Referrer-Policy", "no-referrer")
        req.send_header("X-Content-Type-Options", "nosniff")
        req.send_header("Content-Security-Policy",
                        f"default-src 'none'; style-src 'nonce-{self._nonce}'; "
                        f"script-src 'nonce-{self._nonce}'; img-src data:; "
                        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        req.send_header("Connection", "close")
        req.end_headers()
        req.wfile.write(data)

    def _html(self, title: str, body: str, script: bool = False) -> str:
        js = f'<script nonce="{self._nonce}">{_SCRIPT}</script>' if script else ""
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                f'<meta name="referrer" content="no-referrer">'
                f'<meta name="viewport" content="width=device-width,initial-scale=1">'
                f"<title>{html.escape(title)}</title>"
                f'<style nonce="{self._nonce}">{_STYLE}</style></head>'
                f"<body>{body}{js}</body></html>")

    def _get(self, req) -> None:
        if not self._ours(req):
            self._send(req, 404, self._html("Not found", "<p>Not found.</p>"))
            return
        self._send(req, 200, self._html("Portunus: authenticator setup", f"""
<h1>Authenticator setup</h1>
{_PASSKEY_HINT}
<p>The button below shows your setup key and its QR code once. Then this page is
gone, so keep it open until the terminal says the authenticator is set up.</p>
<form method="post" action="/{self._token}"><button type="submit">Show the setup key
</button></form>""", script=True))

    def _post(self, req) -> None:
        if not self._ours(req):
            self._send(req, 404, self._html("Not found", "<p>Not found.</p>"))
            return
        image = qr.svg(self._uri)
        data = base64.b64encode(image.encode("ascii")).decode("ascii")
        self._send(req, 200, self._html("Portunus: authenticator setup", f"""
<h1>Authenticator setup</h1>
<p><img class="qr" alt="QR code of the setup key" src="data:image/svg+xml;base64,{data}"></p>
<p>Scan it with an authenticator app, or add the key by hand to a desktop
authenticator or a password manager (1Password, Bitwarden, KeePassXC, Authy).
Then type the 6-digit code it shows in the terminal.</p>
<p>Setup key: <span class="key">{html.escape(_group(self._secret))}</span></p>
<p>This page is shown once. Closing it does not keep a copy.</p>"""))
        self.outcome = "shown"
        self._on_event("the setup key was shown in the browser; the page is closed now")

    # --- lifecycle ----------------------------------------------------------

    def run(self) -> str:
        try:
            while not self.outcome:
                if time.monotonic() > self._deadline:
                    self.outcome = "expired"
                    break
                self._server.handle_request()
        finally:
            self._server.server_close()
        return self.outcome

    def close(self) -> None:
        self.outcome = self.outcome or "closed"
        self._server.server_close()
