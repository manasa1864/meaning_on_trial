"""Run the web interface:   python ui_server.py   then open http://127.0.0.1:8765

First set up who may sign in (once):   python enroll.py user_1 moderator_1 auditor_1 auditor_2
Users chat: Agent A runs on Groq, Agent B on Gemini (keys in .env). Messages the
mediator cannot settle wait for a person. --mock uses offline stand-in agents.
Only the standard library and cryptography are used. Listens on 127.0.0.1 only.

To rebuild the interface after editing ui/src:   cd ui && npm install && npm run build
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import sys
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mot.accounts import AuthError
from mot.audit_log import LogError
from mot.live_llm import KEY_VARS, load_dotenv
from mot.live_state import LiveState
from mot.ui_api import PEOPLE, ApiError

ROOT = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(ROOT, "ui", "dist")
STATE: LiveState | None = None
MAX_BODY = 8192
# Windows can register .js as text/plain, which browsers refuse together with nosniff
for _type, _ext in (("text/javascript", ".js"), ("text/css", ".css"), ("font/woff2", ".woff2"),
                    ("font/woff", ".woff"), ("image/svg+xml", ".svg")):
    mimetypes.add_type(_type, _ext)
HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "font-src 'self'; connect-src 'self'; frame-ancestors 'none'",
}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"      # on Windows, reuse lets two servers share a port unnoticed


class Handler(BaseHTTPRequestHandler):
    server_version = "MoT-UI"
    timeout = 30                                  # a stalled connection cannot hold a thread for ever

    def log_message(self, fmt, *args):            # quiet: never log request bodies or tokens
        pass

    # ---------------------------------------------------------------- helpers
    def _send(self, code, body: bytes, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj).encode(), extra=extra)

    def _sid(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["mot_session"].value if "mot_session" in c else None

    def _local(self):
        """Refuse other host names, so a web page cannot reach this server by pointing its own name at it."""
        if not re.fullmatch(rf"(127\.0\.0\.1|localhost):{self.server.server_address[1]}", self.headers.get("Host") or ""):
            raise ApiError(403, "Open this page at http://127.0.0.1 instead.")

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or origin.split("://", 1)[-1] == self.headers.get("Host")

    def _read(self) -> bytes | None:
        """The whole body, before anything is refused: closing a connection with unread data makes
        Windows drop the answer too. None if it is too large (read and thrown away, up to 1 MB)."""
        n = int(self.headers.get("Content-Length") or 0)
        if 0 <= n <= MAX_BODY:
            return self.rfile.read(n)
        left = min(max(n, 0), 1_000_000)
        while left > 0 and (chunk := self.rfile.read(min(left, 65536))):
            left -= len(chunk)
        return None

    def _body(self, raw: bytes | None) -> dict:
        if raw is None:
            raise ApiError(413, "Request too large.")
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            raise ApiError(415, "JSON only.")
        try:
            data = json.loads(raw or b"{}")
            json.dumps(data, ensure_ascii=False).encode()      # half characters (lone surrogates) are refused
        except (ValueError, RecursionError):
            raise ApiError(400, "Bad JSON.")
        if not isinstance(data, dict):
            raise ApiError(400, "Bad JSON.")
        return data

    # ---------------------------------------------------------------- routes
    def do_GET(self):
        url = urlparse(self.path)
        st = STATE
        try:
            self._local()
            if url.path == "/api/state":
                return self._json(200, st.state(self._sid()))
            if url.path == "/api/timeline":
                return self._json(200, st.timeline(self._sid(), parse_qs(url.query).get("case", [""])[0]))
            if url.path == "/api/verify":
                return self._json(200, st.verify(self._sid()))
            if url.path.startswith("/api/"):
                return self._json(404, {"error": "Not found."})
        except ApiError as e:
            return self._json(e.status, {"error": e.message})
        except Exception as e:
            return self._crash(e)
        self._static(url.path)

    def do_POST(self):
        st = STATE
        try:
            raw = self._read()
            self._local()
            if not self._same_origin():
                raise ApiError(403, "Cross-site request refused.")
            body = self._body(raw)
            path = urlparse(self.path).path
            sid = self._sid()
            if path == "/api/signin":
                r = st.sign_in_account(*(str(body.get(k, ""))[:200] for k in ("person", "passphrase", "code")))
                cookie = f"mot_session={r.pop('sid')}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900"
                return self._json(200, r, extra={"Set-Cookie": cookie})
            if path == "/api/chat":
                return self._json(200, st.chat(sid, str(body.get("conversation", "")), str(body.get("text", ""))))
            if path == "/api/confirm":
                return self._json(200, st.confirm(sid, str(body.get("conversation", "")), str(body.get("id", "")),
                                                  body.get("yes") is True))
            if path == "/api/cancel":
                return self._json(200, st.cancel(sid, str(body.get("conversation", "")), str(body.get("case", ""))))
            if path == "/api/signout":
                st.sign_out(sid)
                return self._json(200, {"ok": True}, extra={"Set-Cookie": "mot_session=; Max-Age=0; Path=/"})
            if path == "/api/unlock":
                return self._json(200, st.unlock(sid, str(body.get("case", "")), str(body.get("passphrase", ""))[:200],
                                                 str(body.get("code", ""))[:12]))
            if path == "/api/decide":
                return self._json(200, st.decide(sid, str(body.get("case", "")), str(body.get("decision", "")),
                                                 str(body.get("reason", ""))))
            if path == "/api/release":
                return self._json(200, st.release(sid, str(body.get("agent", "")), str(body.get("reason", ""))))
            if path == "/api/keys/refill":
                return self._json(200, st.refill_verified(sid, *(str(body.get(k, ""))[:200]
                                                          for k in ("reviewer", "passphrase", "code"))))
            return self._json(404, {"error": "Not found."})
        except ApiError as e:
            return self._json(e.status, {"error": e.message})
        except (ValueError, TypeError):
            return self._json(400, {"error": "Bad request."})
        except Exception as e:
            return self._crash(e)

    def _crash(self, e):
        if isinstance(e, ConnectionError):             # the browser went away
            return
        if isinstance(e, AuthError):                   # the accounts file is damaged
            return self._json(503, {"error": str(e)})
        if isinstance(e, LogError):                    # no record, no action
            print(f"  {e}", file=sys.stderr)
            return self._json(503, {"error": "The audit log cannot be written, so nothing was done."})
        traceback.print_exc()
        self._json(500, {"error": "Something went wrong on the server. Details are in its terminal window."})

    def _static(self, path):
        rel = os.path.normpath(path.lstrip("/")) or "index.html"
        full = os.path.realpath(os.path.join(DIST, rel))
        if not full.startswith(os.path.realpath(DIST) + os.sep) or not os.path.isfile(full):
            full = os.path.join(DIST, "index.html")          # single-page app fallback
        if not os.path.isfile(full):
            return self._send(503, b"Interface not built. Run: cd ui && npm install && npm run build",
                              "text/plain")
        with open(full, "rb") as f:
            self._send(200, f.read(), mimetypes.guess_type(full)[0] or "application/octet-stream")


def main():
    global STATE
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--mock", action="store_true", help="chat with offline stand-ins, no API keys")
    a = ap.parse_args()
    try:
        server = Server(("127.0.0.1", a.port), Handler)
    except OSError:
        sys.exit(f"Port {a.port} is already in use. Close the other server window, or use --port {a.port + 1}.")
    load_dotenv(os.path.join(ROOT, ".env"))
    try:                                          # practice runs never mix with the real log
        STATE = LiveState(os.path.join(ROOT, "accounts.json"), mock=a.mock,
                          data_dir=os.path.join(ROOT, "data", "mock" if a.mock else "live"))
        STATE.accounts.people()
    except (LogError, AuthError) as e:
        sys.exit(str(e))
    print("MEANING ON TRIAL: web interface")
    print(f"  http://127.0.0.1:{a.port}\n")
    enrolled = [p for p in STATE.accounts.people() if p in PEOPLE]
    if enrolled:
        print(f"  Can sign in: {', '.join(enrolled)}")
    else:
        print("  Nobody can sign in yet. Run:  python enroll.py user_1 moderator_1 auditor_1 auditor_2")
    reviewers = [p for p in enrolled if PEOPLE[p] in ("Auditor", "Moderator")]
    if enrolled and len(reviewers) < 2:
        print("  Note: high-risk messages need two approvals. Set up two of: auditor_1, auditor_2, moderator_1.")
    missing = [v for v in KEY_VARS.values() if not os.environ.get(v)]
    if a.mock:
        print("  Chat agents: offline stand-ins (--mock).")
    elif missing:
        print(f"  Chat will not work yet: {', '.join(missing)} not set (see .env.example, or use --mock).")
    else:
        print("  Chat agents: Agent A on Groq, Agent B on Gemini.")
    print("\n  Ctrl+C to stop.")
    sys.stdout.flush()
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
