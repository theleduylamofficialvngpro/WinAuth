"""server_example.py - tiny 2FA server that works with WinAuth (or any TOTP app).

Run:      python server_example.py            (listens on 127.0.0.1:8787)

1) Enroll a user  -> returns an otpauth:// link. Paste it into WinAuth
   (Add account -> Paste otpauth link) or turn it into a QR code.
   curl -X POST localhost:8787/enroll -d "{\"user\":\"bob\",\"issuer\":\"MyApp\",\"period\":30}"

2) Verify a code  -> {"ok": true/false}
   curl -X POST localhost:8787/verify -d "{\"user\":\"bob\",\"code\":\"123456\"}"

Code lifetime ("period") can be 5-60 seconds. WinAuth reads it from the link, so the app and the
server always agree. Features: +-1 step clock tolerance, replay protection (a code works once),
and a lockout after 5 wrong tries per minute.

NOTE: users.json stores secrets in plain text for simplicity. In production encrypt them
(or keep them in a database/secret manager) and put the server behind HTTPS.
"""
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import authcore as core

DB = Path(__file__).with_name("users.json")
users = json.loads(DB.read_text()) if DB.exists() else {}
fails = {}  # user -> [timestamps]


def save():
    DB.write_text(json.dumps(users, indent=2))


def enroll(user, issuer="MyApp", period=30, digits=6):
    period = max(5, min(core.MAX_PERIOD, int(period)))
    secret = core.generate_secret()
    users[user] = {"secret": secret, "period": period, "digits": digits, "last": -1}
    save()
    return {"secret": secret, "period": period,
            "uri": core.build_uri(issuer, user, secret, period, digits)}


def verify(user, code):
    u = users.get(user)
    now = time.time()
    recent = [t for t in fails.get(user, []) if now - t < 60]
    if len(recent) >= 5:
        return False, "too many attempts, wait a minute"
    if not u:
        return False, "unknown user"
    counter = core.verify_totp(u["secret"], code, u["period"], u["digits"], window=1, now=now)
    if counter is None or counter <= u["last"]:
        fails[user] = recent + [now]
        return False, "invalid or already used code"
    u["last"] = counter
    save()
    fails.pop(user, None)
    return True, "ok"


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/enroll":
                return self._send(200, enroll(data["user"], data.get("issuer", "MyApp"),
                                              data.get("period", 30), data.get("digits", 6)))
            if self.path == "/verify":
                ok, msg = verify(data["user"], data["code"])
                return self._send(200 if ok else 401, {"ok": ok, "message": msg})
            self._send(404, {"error": "not found"})
        except (KeyError, ValueError, json.JSONDecodeError) as ex:
            self._send(400, {"error": str(ex)})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("2FA server on http://127.0.0.1:8787  (POST /enroll, POST /verify)")
    ThreadingHTTPServer(("127.0.0.1", 8787), Handler).serve_forever()
