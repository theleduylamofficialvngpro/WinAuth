"""authcore.py - TOTP, importers and encrypted vault for WinAuth (no GUI)."""
import base64
import binascii
import hashlib
import hmac
import json
import os
import shutil
import socket
import struct
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

ALGOS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
MAGIC_VAULT = b"WAV1"
MAGIC_BACKUP = b"WAB1"
MIN_PERIOD = 5
MAX_PERIOD = 60
NATIVE = None  # set by the app: a native.Native instance (Authenticator.dll etc.)
TIME_OFFSET = 0.0  # seconds, set from NTP
DEFAULT_SETTINGS = {"autolock_min": 5, "default_period": 30, "hide_codes": False,
                    "accent": "Blue", "clip_sec": 30,
                    "lock_on_hide": True, "startup": False,
                    "bypass_delete": True, "backup_keep": 30}


class WrongPassword(Exception):
    pass


# --------------------------------------------------------------------- TOTP
def norm_algo(a: str) -> str:
    return "".join(str(a).replace("-", "").replace("_", "").split()).upper()


def clean_secret(s: str) -> str:
    return "".join(s.split()).replace("-", "").upper()


def b32decode(s: str) -> bytes:
    s = clean_secret(s)
    s += "=" * (-len(s) % 8)
    try:
        key = base64.b32decode(s)
    except (binascii.Error, ValueError):
        raise ValueError("Secret key is not valid Base32")
    if not key:
        raise ValueError("Secret key is empty")
    return key


def time_now() -> float:
    return time.time() + TIME_OFFSET


def totp(secret, period=30, digits=6, algo="SHA1", now=None) -> str:
    now = time_now() if now is None else now
    if NATIVE is not None and NATIVE.has("Authenticator"):
        try:
            return NATIVE.totp(clean_secret(secret), period, digits, algo, now)
        except ValueError:
            raise
    counter = int(now // period)
    mac = hmac.new(b32decode(secret), struct.pack(">Q", counter), ALGOS[algo]).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp(secret, code, period=30, digits=6, algo="SHA1", window=1, now=None):
    """Server-side check. Returns the matched counter (int) or None. window = steps of tolerance."""
    now = time_now() if now is None else now
    code = "".join(str(code).split())
    for i in range(-window, window + 1):
        t = now + i * period
        if hmac.compare_digest(totp(secret, period, digits, algo, t), code):
            return int(t // period)
    return None


def generate_secret(nbytes=20) -> str:
    return base64.b32encode(os.urandom(nbytes)).decode().rstrip("=")


def build_uri(issuer, name, secret, period=30, digits=6, algo="SHA1") -> str:
    label = quote(f"{issuer}:{name}" if issuer else name, safe="@")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm={algo}&digits={digits}&period={period}")


def ntp_offset(server="pool.ntp.org", timeout=3.0) -> float:
    """Seconds to ADD to the local clock to get true time (SNTP)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.time()
        s.sendto(b"\x1b" + 47 * b"\0", (server, 123))
        data, _ = s.recvfrom(48)
        t3 = time.time()
    secs, frac = struct.unpack("!II", data[40:48])
    return (secs - 2208988800 + frac / 2 ** 32) - (t0 + t3) / 2


def make_entry(issuer, name, secret, algo="SHA1", digits=6, period=30, id=None) -> dict:
    algo = norm_algo(algo or "SHA1")
    if algo not in ALGOS:
        raise ValueError(f"Unsupported algorithm: {algo}")
    digits, period = int(digits), int(period)
    if digits not in (6, 7, 8):
        raise ValueError("Digits must be 6, 7 or 8")
    if not 5 <= period <= MAX_PERIOD:
        raise ValueError(f"Code lifetime must be between 5 and {MAX_PERIOD} seconds")
    secret = clean_secret(secret)
    b32decode(secret)  # validate
    issuer, name = (issuer or "").strip(), (name or "").strip()
    if not issuer and not name:
        raise ValueError("Enter an issuer or an account name")
    return {"id": id or uuid.uuid4().hex, "issuer": issuer, "name": name,
            "secret": secret, "algo": algo, "digits": digits, "period": period}


# ------------------------------------------------------------------ Importers
def parse_otpauth(uri: str) -> dict:
    u = urlparse(uri.strip())
    if u.scheme != "otpauth":
        raise ValueError("Not an otpauth:// link")
    if u.netloc.lower() != "totp":
        raise ValueError("Only time-based (TOTP) accounts are supported")
    q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
    label = unquote(u.path.lstrip("/"))
    issuer, name = q.get("issuer", ""), label
    if ":" in label:
        lab_issuer, name = label.split(":", 1)
        issuer = issuer or lab_issuer
    if "secret" not in q:
        raise ValueError("Link has no secret")
    return make_entry(issuer, name.strip(), q["secret"], q.get("algorithm", "SHA1"),
                      q.get("digits", 6), q.get("period", 30))


def _varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        if not c & 0x80:
            return r, i
        s += 7


def _fields(b):
    i = 0
    while i < len(b):
        k, i = _varint(b, i)
        f, w = k >> 3, k & 7
        if w == 0:
            v, i = _varint(b, i)
        elif w == 2:
            n, i = _varint(b, i)
            v = b[i:i + n]
            i += n
        elif w == 1:
            v, i = b[i:i + 8], i + 8
        elif w == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError("Corrupt migration data")
        yield f, v


def parse_migration(uri: str) -> list:
    """Google Authenticator 'Export accounts' QR (otpauth-migration://offline?data=...)."""
    data = parse_qs(urlparse(uri.strip()).query).get("data", [""])[0].replace(" ", "+")
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4))
        entries = []
        for f, v in _fields(raw):
            if f != 1:
                continue
            p = {"secret": b"", "name": "", "issuer": "", "algo": 1, "digits": 1, "type": 2}
            for pf, pv in _fields(v):
                if pf == 1: p["secret"] = pv
                elif pf == 2: p["name"] = pv.decode("utf-8", "replace")
                elif pf == 3: p["issuer"] = pv.decode("utf-8", "replace")
                elif pf == 4: p["algo"] = pv
                elif pf == 5: p["digits"] = pv
                elif pf == 6: p["type"] = pv
            algo = {0: "SHA1", 1: "SHA1", 2: "SHA256", 3: "SHA512"}.get(p["algo"])
            if p["type"] == 1 or algo is None or not p["secret"]:
                continue  # HOTP / MD5 not supported
            name, issuer = p["name"], p["issuer"]
            if ":" in name:
                a, b_ = name.split(":", 1)
                issuer, name = issuer or a, b_.strip()
            entries.append(make_entry(issuer, name, base64.b32encode(p["secret"]).decode(),
                                      algo, 8 if p["digits"] == 2 else 6, 30))
        return entries
    except (ValueError, IndexError, binascii.Error):
        raise ValueError("Could not read the migration data")


def parse_any(text: str):
    """Returns (entries, errors) from any text containing otpauth:// links."""
    entries, errors = [], []
    for line in text.replace(",", "\n").split():
        line = line.strip()
        if not line:
            continue
        try:
            if line.startswith("otpauth-migration://"):
                entries += parse_migration(line)
            elif line.startswith("otpauth://"):
                entries.append(parse_otpauth(line))
            else:
                errors.append("Unrecognized: " + line[:40])
        except ValueError as e:
            errors.append(str(e))
    return entries, errors


def decode_qr(bgr) -> list:
    """Decode every QR code found in a BGR numpy image (multi-scale + tiled for big screens)."""
    try:  # zxing-cpp is far more robust than OpenCV's detector
        import zxingcpp
        found = [r.text for r in zxingcpp.read_barcodes(bgr, formats=zxingcpp.BarcodeFormat.QRCode) if r.text]
        if found:
            return list(dict.fromkeys(found))
    except ImportError:
        pass
    try:
        import cv2
    except ImportError:
        return []
    det = cv2.QRCodeDetector()
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    out = []

    def attempt(img):
        found = []
        try:
            ok, infos, _, _ = det.detectAndDecodeMulti(img)
            if ok:
                found += [t for t in infos if t]
        except cv2.error:
            pass
        if not found:
            try:
                t, _, _ = det.detectAndDecode(img)
                if t:
                    found.append(t)
            except cv2.error:
                pass
        return found

    def scan(img):
        h, w = img.shape[:2]
        for scale in (1.0, 0.5, 0.75, 1.5, 2.0, 0.35, 3.0):
            if max(h, w) * scale > 6000:
                continue
            im = img if scale == 1.0 else cv2.resize(
                img, None, fx=scale, fy=scale,
                interpolation=cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC)
            r = attempt(im)
            if r:
                return r
        return []

    out = scan(gray)
    if not out and max(gray.shape) > 900:  # screen-sized image: scan overlapping tiles
        h, w = gray.shape
        th, tw = max(h // 2, 500), max(w // 3, 500)
        for y in range(0, max(h - th // 2, 1), th // 2):
            for x in range(0, max(w - tw // 2, 1), tw // 2):
                out += scan(gray[y:y + th, x:x + tw])
    if not out:  # last resort: sharpen contrast
        _, bw = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        out = scan(bw)
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------- Vault
def _kdf(pw: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(pw.encode("utf-8"))


def _seal(magic, key, salt, payload) -> bytes:
    nonce = os.urandom(12)
    return magic + salt + nonce + AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), magic)


def _open(magic, blob, pw):
    if blob[:4] != magic or len(blob) < 48:
        raise ValueError("This is not a valid WinAuth file")
    salt, nonce = blob[4:20], blob[20:32]
    key = _kdf(pw, salt)
    try:
        data = AESGCM(key).decrypt(nonce, blob[32:], magic)
    except InvalidTag:
        raise WrongPassword()
    return json.loads(data), key, salt


class Vault:
    def __init__(self, path):
        self.path = Path(path)
        self.key = self.salt = None
        self.entries, self.settings = [], dict(DEFAULT_SETTINGS)

    @property
    def unlocked(self):
        return self.key is not None

    def exists(self):
        return self.path.exists()

    def create(self, pw):
        self.salt, self.entries = os.urandom(16), []
        self.key, self.settings = _kdf(pw, self.salt), dict(DEFAULT_SETTINGS)
        self.save()

    def unlock(self, pw):
        payload, key, salt = _open(MAGIC_VAULT, self.path.read_bytes(), pw)
        self.key, self.salt = key, salt
        self.entries = payload.get("entries", [])
        self.settings = {**DEFAULT_SETTINGS, **payload.get("settings", {})}

    def lock(self):
        self.key = None
        self.entries = []

    def save(self):
        blob = _seal(MAGIC_VAULT, self.key, self.salt,
                     {"entries": self.entries, "settings": self.settings})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(blob)
        if self.path.exists():
            shutil.copy2(self.path, self.path.with_suffix(".bak"))
        os.replace(tmp, self.path)

    def change_password(self, pw):
        self.salt = os.urandom(16)
        self.key = _kdf(pw, self.salt)
        self.save()

    def add(self, entries) -> int:
        seen = {(e["secret"], e["issuer"], e["name"]) for e in self.entries}
        added = 0
        for e in entries:
            k = (e["secret"], e["issuer"], e["name"])
            if k not in seen:
                self.entries.append(e)
                seen.add(k)
                added += 1
        if added:
            self.save()
        return added

    def update(self, entry):
        self.entries = [entry if e["id"] == entry["id"] else e for e in self.entries]
        self.save()

    def delete(self, entry_id):
        self.entries = [e for e in self.entries if e["id"] != entry_id]
        self.save()

    def backup_to(self, folder, keep=30):
        """Copies the (already encrypted) vault into `folder` as vault_<time>.winbak; keeps the newest `keep`."""
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / time.strftime("vault_%Y-%m-%d_%H-%M-%S.winbak")
        n = 1
        while dest.exists():
            dest = folder / time.strftime(f"vault_%Y-%m-%d_%H-%M-%S_{n}.winbak")
            n += 1
        shutil.copy2(self.path, dest)
        old = sorted(folder.glob("vault_*.winbak"), key=lambda p: p.stat().st_mtime, reverse=True)[max(keep, 1):]
        for p in old:
            try:
                p.unlink()
            except OSError:
                pass
        return dest

    @staticmethod
    def read_vault_file(path, pw) -> list:
        """Reads the accounts of a vault file / .winbak (encrypted with the master password it had)."""
        return _open(MAGIC_VAULT, Path(path).read_bytes(), pw)[0].get("entries", [])

    def export_backup(self, path, pw):
        salt = os.urandom(16)
        Path(path).write_bytes(_seal(MAGIC_BACKUP, _kdf(pw, salt), salt, {"entries": self.entries}))

    @staticmethod
    def read_backup(path, pw) -> list:
        return _open(MAGIC_BACKUP, Path(path).read_bytes(), pw)[0].get("entries", [])
