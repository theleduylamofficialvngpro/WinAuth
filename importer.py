"""importer.py - reads account files: .json, .conf/.ini and .authwin.

Every account needs   Issuer (required), Secret Key (required)
and may have          Account, Algorithm (default SHA1), Digits (default 6), Code lifetime (default 30 s).
A file is imported all-or-nothing: if anything is missing or wrong, nothing is imported and the
problems are reported, so a typo never silently creates a broken account."""
import json
import re
from datetime import datetime
from pathlib import Path

import authcore as core

EXTS = (".json", ".conf", ".ini", ".authwin")
ALIASES = {
    "issuer": ("issuer", "service", "provider", "site"),
    "account": ("account", "name", "user", "username", "label", "email"),
    "secret": ("secret", "secret_key", "secretkey", "key", "seed"),
    "algorithm": ("algorithm", "algo", "hash"),
    "digits": ("digits", "digit", "length"),
    "period": ("period", "lifetime", "code_lifetime", "timeout", "interval", "step"),
}
DEFAULTS = {"algorithm": "SHA1", "digits": 6, "period": 30}


class ImportProblem(Exception):
    pass


def is_candidate(p: Path) -> bool:
    n = p.name.lower()
    return p.is_file() and p.suffix.lower() in EXTS and not n.startswith("_") and not n.startswith(".")


def _canon(d: dict) -> dict:
    flat = {re.sub(r"[\s\-]+", "_", str(k).strip().lower()): v for k, v in d.items()}
    out = {}
    for field, names in ALIASES.items():
        for n in names:
            if n in flat and str(flat[n]).strip() != "":
                out[field] = flat[n]
                break
    return out


def _parse_json(text):
    data = json.loads(text)
    if isinstance(data, dict) and isinstance(data.get("accounts"), list):
        data = data["accounts"]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
        raise ImportProblem("JSON must be one account object, a list of accounts, or {\"accounts\": [...]}.")
    return [_canon(x) for x in data]


def _parse_conf(text):
    blocks, cur = [], {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            if not line and cur and False:
                pass
            continue
        if line.startswith("[") and line.endswith("]"):
            if cur:
                blocks.append(cur)
            cur = {}
            title = line[1:-1].strip()
            if title and title.lower() not in ("account", "winauth"):
                cur["_title"] = title
            continue
        if "=" not in line and ":" not in line:
            raise ImportProblem(f"Cannot understand line: {line[:60]!r}")
        k, v = re.split(r"\s*[=:]\s*", line, maxsplit=1)
        cur[k] = v.strip().strip('"').strip("'")
    if cur:
        blocks.append(cur)
    out = []
    for b in blocks:
        title = b.pop("_title", None)
        c = _canon(b)
        if title and "issuer" not in c:
            c["issuer"] = title
        out.append(c)
    return out


def _num(v, what):
    if v in (None, ""):
        return 0
    m = re.fullmatch(r"\s*(\d+)\s*(s|sec|secs|seconds)?\s*", str(v), re.I)
    if not m:
        raise ValueError(f"{what} '{v}' is not a number.")
    return int(m.group(1))


def build_entries(raw_list, native=None, label="file"):
    """Validates every account. Returns (entries, problems[str])."""
    entries, problems = [], []
    if not raw_list:
        problems.append(f"{label}: no accounts found in this file.")
    for i, r in enumerate(raw_list, 1):
        who = f"{label} · account #{i}" + (f" ({r['issuer']})" if r.get("issuer") else "")
        try:
            digits, period = _num(r.get("digits"), "Digits"), _num(r.get("period"), "Code lifetime")
        except ValueError as ex:
            problems.append(f"{who}: {ex}")
            continue
        algo = str(r.get("algorithm", "")).strip()
        secret = str(r.get("secret", ""))
        issuer, account = str(r.get("issuer", "")).strip(), str(r.get("account", "")).strip()
        if native and native.has("bypass"):
            msgs = native.validate_entry(issuer, account, secret, algo, digits, period)
        else:
            msgs = _py_validate(issuer, secret, algo, digits, period)
        if msgs:
            problems += [f"{who}: {m}" for m in msgs]
            continue
        try:
            entries.append(core.make_entry(issuer, account, core.clean_secret(secret), core.norm_algo(algo or DEFAULTS["algorithm"]),
                                           digits or DEFAULTS["digits"], period or DEFAULTS["period"]))
        except ValueError as ex:
            problems.append(f"{who}: {ex}")
    return entries, problems


def _py_validate(issuer, secret, algo, digits, period):
    """Pure-Python twin of bypass.dll (used only when the DLL is missing)."""
    m = []
    if not issuer.strip():
        m.append("Issuer is required but missing.")
    if not secret.strip():
        m.append("Secret Key is required but missing.")
    else:
        try:
            if len(core.b32decode(secret)) < 10:
                m.append("Secret Key is too short (needs at least 16 Base32 characters).")
        except ValueError:
            m.append("Secret Key is not valid Base32 (use only A-Z and 2-7).")
    if algo and core.norm_algo(algo) not in core.ALGOS:
        m.append(f"Algorithm '{algo}' is not supported (use SHA1, SHA256 or SHA512).")
    if digits and not 6 <= digits <= 8:
        m.append(f"Digits must be 6, 7 or 8 (got {digits}).")
    if period and not core.MIN_PERIOD <= period <= core.MAX_PERIOD:
        m.append(f"Code lifetime must be {core.MIN_PERIOD}-{core.MAX_PERIOD} seconds (got {period}).")
    return m


def read_file(path, native=None):
    """Returns (entries, problems). Never raises for bad content."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as ex:
        return [], [f"{p.name}: cannot read the file ({ex})."]
    try:
        raw = _parse_conf(text) if p.suffix.lower() in (".conf", ".ini") else _parse_json(text)
    except json.JSONDecodeError as ex:
        return [], [f"{p.name}: not valid JSON (line {ex.lineno}, column {ex.colno}: {ex.msg})."]
    except ImportProblem as ex:
        return [], [f"{p.name}: {ex}"]
    entries, problems = build_entries(raw, native, p.name)
    return ([], problems) if problems else (entries, [])   # all-or-nothing


def to_authwin(entries) -> str:
    """Editable export: plain JSON, one object per account."""
    accounts = [{"issuer": e["issuer"], "account": e["name"], "secret": e["secret"],
                 "algorithm": e["algo"], "digits": e["digits"], "period": e["period"]} for e in entries]
    doc = {"format": "authwin", "version": 1, "exported": datetime.now().isoformat(timespec="seconds"),
           "accounts": accounts}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
