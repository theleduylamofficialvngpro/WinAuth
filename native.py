"""native.py - loads the native modules (bin\\*.dll) with ctypes.

  Authenticator.dll  TOTP generation / verification
  Security.dll       SHA-256, random, secure wipe (used for the integrity check of bin\\)
  bypass.dll         validation of accounts dropped into the bypass folder
  realtime.dll       network time (SNTP) and clock-offset helpers

If a module is missing the app keeps working with a pure-Python fallback and says so in Settings."""
import ctypes as C
import os
import sys
from pathlib import Path

NAMES = ("Authenticator", "Security", "bypass", "realtime")
ERR_TEXT = {1: "Issuer is required but missing.", 2: "Secret Key is required but missing.",
            3: "Secret Key is not valid Base32 (use only A-Z and 2-7).", 4: "Algorithm is not supported (use SHA1, SHA256 or SHA512).",
            5: "Digits must be 6, 7 or 8.", 6: "Code lifetime must be 5-60 seconds.", 7: "Invalid argument.",
            8: "Secret Key is too short (needs at least 16 Base32 characters)."}


class Native:
    def __init__(self, bin_dir=None):
        self.bin_dir = Path(bin_dir) if bin_dir else None
        self.lib, self.problems = {}, {}
        if self.bin_dir:
            for n in NAMES:
                self._load(n)

    def _load(self, name):
        cand = self.bin_dir / (f"{name}.dll" if sys.platform == "win32" else f"{name.lower()}.so")
        try:
            if not cand.exists():
                raise FileNotFoundError("file not found")
            if sys.platform == "win32" and hasattr(os, "add_dll_directory"):
                os.add_dll_directory(str(self.bin_dir))
            self.lib[name] = self._bind(name, C.CDLL(str(cand)))
        except Exception as ex:
            self.problems[name] = str(ex)

    @staticmethod
    def _bind(name, d):
        if name == "Authenticator":
            d.wa_totp.argtypes = [C.c_char_p, C.c_int, C.c_int, C.c_char_p, C.c_double, C.c_char_p, C.c_size_t]
            d.wa_verify.argtypes = [C.c_char_p, C.c_char_p, C.c_int, C.c_int, C.c_char_p, C.c_int, C.c_double]
            d.wa_verify.restype = C.c_longlong
            d.wa_b32_valid.argtypes = [C.c_char_p]
        elif name == "Security":
            d.sec_sha256_file.argtypes = [C.c_char_p, C.c_char_p]
            d.sec_sha256_hex.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p]
            d.sec_random.argtypes = [C.c_void_p, C.c_size_t]
        elif name == "bypass":
            d.bp_validate.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_char_p, C.c_int, C.c_int, C.c_char_p, C.c_size_t]
        elif name == "realtime":
            d.rt_ntp_offset.argtypes = [C.c_char_p, C.c_int, C.POINTER(C.c_double)]
        return d

    def has(self, name):
        return name in self.lib

    def status(self):
        """[(name, loaded, problem)] for the Settings page."""
        return [(n, n in self.lib, self.problems.get(n, "")) for n in NAMES]

    # ---- Authenticator.dll
    def totp(self, secret, period, digits, algo, t):
        d = self.lib["Authenticator"]
        buf = C.create_string_buffer(16)
        r = d.wa_totp(secret.encode(), int(period), int(digits), algo.encode(), float(t), buf, 16)
        if r:
            raise ValueError(ERR_TEXT.get(r, f"TOTP error {r}"))
        return buf.value.decode()

    def verify(self, secret, code, period, digits, algo, window, t):
        r = self.lib["Authenticator"].wa_verify(secret.encode(), str(code).encode(), int(period), int(digits),
                                                algo.encode(), int(window), float(t))
        return None if r < 0 else int(r)

    # ---- Security.dll
    def sha256_file(self, path):
        out = C.create_string_buffer(65)
        if self.lib["Security"].sec_sha256_file(str(path).encode("utf-8"), out) != 0:
            raise OSError(f"cannot read {path}")
        return out.value.decode()

    # ---- bypass.dll
    def validate_entry(self, issuer, account, secret, algo, digits, period):
        """Returns a list of problems ([] = valid). Missing algo/digits/period mean the defaults."""
        err = C.create_string_buffer(800)
        r = self.lib["bypass"].bp_validate((issuer or "").encode(), (account or "").encode(), (secret or "").encode(),
                                           (algo or "").encode(), int(digits or 0), int(period or 0), err, 800)
        return [] if r == 0 else [m for m in err.value.decode().split("\n") if m]

    # ---- realtime.dll
    def ntp_offset(self, host, timeout_ms=2500):
        off = C.c_double()
        r = self.lib["realtime"].rt_ntp_offset(host.encode(), int(timeout_ms), C.byref(off))
        if r:
            raise OSError(f"NTP query failed ({r})")
        return off.value


def find_bin_dir(base: Path):
    for cand in (base / "bin", base / "native_build"):
        if cand.is_dir():
            return cand
    return None
