"""IIS scanner core. No terminal or web code lives here: every result is sent
through an event callback, which the CLI reporter and the web UI subscribe to.

Events: ("start", dict), ("section", {"id", "title"}), ("finding", Finding),
("log", str), ("done", dict).

Adding a check: write a method, decorate it with @check(id, title), and put the
id in CHECK_ORDER where it should run.
"""

import base64
import re
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from . import __version__, data, tools
from .http import Http, HttpConfig, ScanCancelled, rand_name
from .manual import build_manual_checks
from .models import Finding

HT = "https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/iis-internet-information-services.html"

# id -> (title, method name, intrusive)
CHECKS: Dict[str, Tuple[str, str, bool]] = {}

CHECK_ORDER = [
    "fingerprint", "tls", "host-header", "https-redirect", "security-headers", "cookies",
    "default-page", "verbose-errors", "handlers", "debug", "methods", "ms15-034",
    "internal-ip", "ntlm", "discovery", "sensitive-files", "aspnet-handlers", "telerik",
    "dir-listing", "bin-dll", "auth-bypass", "machinekey", "tilde",
]


def check(cid: str, title: str, intrusive: bool = False):
    def deco(fn):
        CHECKS[cid] = (title, fn.__name__, intrusive)
        return fn
    return deco


@dataclass
class ScanOptions:
    url: str
    timeout: float = 10
    verify_ssl: bool = False
    proxy: Optional[str] = None
    user_agent: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    threads: int = 10
    delay: float = 0.0
    checks: Optional[List[str]] = None     # only these (None = all)
    skip: List[str] = field(default_factory=list)
    intrusive: bool = False                # PUT/MOVE/DELETE upload test
    shortscan: bool = True
    shortscan_path: Optional[str] = None
    shortscan_timeout: int = 900
    wordlist: Optional[str] = None
    discovery: bool = True
    max_pages: int = 10

    def to_dict(self):
        d = dict(self.__dict__)
        # Never persist credentials passed as headers.
        d["headers"] = {k: ("<redacted>" if k.lower() in ("authorization", "cookie") else v)
                        for k, v in (self.headers or {}).items()}
        return d


class Scanner:
    def __init__(self, opts: ScanOptions, emit: Optional[Callable[[str, object], None]] = None,
                 cancel: Optional[threading.Event] = None):
        self.opts = opts
        self.cancel = cancel or threading.Event()
        self.http = Http(HttpConfig(url=opts.url, timeout=opts.timeout, verify_ssl=opts.verify_ssl,
                                    proxy=opts.proxy, user_agent=opts.user_agent,
                                    headers=opts.headers, threads=opts.threads, delay=opts.delay),
                         cancel=self.cancel)
        self.emit = emit or (lambda *_: None)
        self.findings: List[Finding] = []
        self._current = ""
        self._lock = threading.Lock()

        # Shared context filled by earlier checks.
        self.root = None
        self.is_iis = False
        self.iis_version: Optional[str] = None
        self.target_ips: Set[str] = set()
        self.discovered: Dict[str, dict] = {}     # path -> {status, length, location}
        self.protected: Set[str] = set()          # dir paths returning 401/403
        self.pages: List[str] = []                # .aspx pages that returned 200
        self.assemblies: Set[str] = set()         # assembly names (from leaked configs)
        self.webdav = False
        self.basic_auth = False

    # ── plumbing ─────────────────────────────────────────────────────────────

    def add(self, name, severity, status, detail, evidence=None, recommendation="",
            references=None, tags=None):
        f = Finding(check=self._current, name=name, severity=severity, status=status,
                    detail=detail, evidence=list(evidence or []), recommendation=recommendation,
                    references=list(references or []), tags=list(tags or []))
        with self._lock:
            self.findings.append(f)
        self.emit("finding", f)
        return f

    def log(self, msg: str):
        self.emit("log", msg)

    def parallel(self, fn, items):
        """Run fn over items with the configured thread count, keeping order."""
        items = list(items)
        if not items:
            return []
        with ThreadPoolExecutor(max_workers=max(1, self.opts.threads)) as ex:
            futures = [ex.submit(fn, it) for it in items]
            out = []
            for fut in futures:
                try:
                    out.append(fut.result())
                except ScanCancelled:
                    self.cancel.set()
                    out.append(None)
        if self.cancel.is_set():
            raise ScanCancelled()
        return out

    def selected_checks(self) -> List[str]:
        ids = [c for c in CHECK_ORDER if c in CHECKS]
        if self.opts.checks:
            wanted = set(self.opts.checks)
            ids = [c for c in ids if c in wanted]
        ids = [c for c in ids if c not in set(self.opts.skip or [])]
        if not self.opts.discovery:
            ids = [c for c in ids if c != "discovery"]
        return ids

    def run(self) -> dict:
        started = time.time()
        self.emit("start", {"target": self.http.base_url, "version": __version__,
                            "checks": self.selected_checks()})
        status = "done"
        error = None
        try:
            try:
                infos = socket.getaddrinfo(self.http.host, self.http.port, proto=socket.IPPROTO_TCP)
                self.target_ips = {i[4][0] for i in infos}
            except OSError:
                pass
            for cid in self.selected_checks():
                if self.cancel.is_set():
                    raise ScanCancelled()
                title, meth, _ = CHECKS[cid]
                self._current = cid
                self.emit("section", {"id": cid, "title": title})
                try:
                    getattr(self, meth)()
                except ScanCancelled:
                    raise
                except Exception as exc:   # one broken check must not end the scan
                    self.add(title, "INFO", "ERROR", f"Check failed: {exc.__class__.__name__}: {exc}")
                if cid == "fingerprint" and self.root is None:
                    error = "target unreachable"
                    status = "error"
                    break
        except ScanCancelled:
            status = "cancelled"
        manual = build_manual_checks(self.findings, self.http.base_url)
        summary = {
            "status": status, "error": error, "requests": self.http.request_count,
            "duration": round(time.time() - started, 1),
            "manual": [m.to_dict() for m in manual],
        }
        self.emit("done", summary)
        return summary

    # ── helpers ──────────────────────────────────────────────────────────────

    def _root_resp(self):
        if self.root is None:
            self.root = self.http.get("", allow_redirects=True)
        return self.root

    @staticmethod
    def _set_cookies(resp) -> List[str]:
        out = []
        for r in list(getattr(resp, "history", []) or []) + [resp]:
            try:
                out.extend(r.raw.headers.getlist("Set-Cookie"))
            except Exception:
                v = r.headers.get("Set-Cookie")
                if v:
                    out.append(v)
        return out

    def _private_ips(self, text: str) -> List[str]:
        return [ip for ip in dict.fromkeys(m.group() for m in data.PRIVATE_IP_RE.finditer(text or ""))
                if ip not in self.target_ips]

    # ══════════════════════════════════════════════════════════════════════════
    # Checks
    # ══════════════════════════════════════════════════════════════════════════

    @check("fingerprint", "Fingerprint: server, framework and version headers")
    def c_fingerprint(self):
        r = self._root_resp()
        if r is None:
            self.add("Connectivity", "INFO", "ERROR",
                     f"Could not connect to {self.http.base_url}. Check the URL, port, proxy and TLS settings.")
            return
        evidence = [f"Final URL: {r.url} (HTTP {r.status_code})"]
        disclosed = []
        for h in data.INFO_HEADERS:
            v = r.headers.get(h)
            if v:
                disclosed.append(f"{h}: {v}")
        server = r.headers.get("Server", "")
        powered = r.headers.get("X-Powered-By", "")
        cookies = " ".join(self._set_cookies(r))
        m = re.search(r"Microsoft-IIS/([\d.]+)", server, re.I)
        aspnet = bool(re.search(r"ASP\.NET", powered, re.I) or r.headers.get("X-AspNet-Version")
                      or "ASP.NET_SessionId" in cookies or "__VIEWSTATE" in r.text[:200000]
                      or ".AspNetCore." in cookies)
        self.is_iis = bool(m or "Microsoft-HTTPAPI" in server or aspnet)
        if m:
            self.iis_version = m.group(1)

        if disclosed:
            self.add("Platform disclosure headers", "LOW", "VULNERABLE",
                     "Response headers disclose server/framework details.",
                     disclosed, "Remove Server (requestFiltering removeServerHeader=\"true\"), "
                     "X-Powered-By (customHeaders remove) and X-AspNet-Version "
                     "(<httpRuntime enableVersionHeader=\"false\"/>), X-AspNetMvc-Version "
                     "(MvcHandler.DisableMvcResponseHeader = true).", tags=["iis"] if self.is_iis else [])

        if self.iis_version:
            win = data.IIS_WINDOWS.get(self.iis_version, "unknown Windows release")
            self.add("IIS version", "INFO", "INFO", f"Microsoft IIS {self.iis_version} ({win}).",
                     evidence, tags=["iis"])
            try:
                old = float(self.iis_version) < 10.0
            except ValueError:
                old = False
            if old:
                self.add("End-of-life platform", "HIGH", "VULNERABLE",
                         f"IIS {self.iis_version} runs on {win}, which no longer receives security updates.",
                         [f"Server: {server}"], "Migrate to a supported Windows Server release.", tags=["iis"])
        elif self.is_iis:
            self.add("IIS / ASP.NET detected", "INFO", "INFO",
                     "IIS or ASP.NET indicators found, but the IIS version is hidden.", evidence, tags=["iis"])
        else:
            self.add("Not obviously IIS", "INFO", "INFO",
                     "No IIS or ASP.NET indicators in the root response. The server may be hidden behind a "
                     "proxy or CDN, or not IIS at all. Results should be read with that in mind.", evidence)

        av = r.headers.get("X-AspNet-Version")
        if av:
            fw = {"4.0.30319": ".NET Framework 4.x", "2.0.50727": ".NET Framework 2.0 to 3.5",
                  "1.1.4322": ".NET Framework 1.1"}.get(av, "unknown")
            sev = "MEDIUM" if av.startswith(("1.", "2.")) else "LOW"
            self.add("ASP.NET version disclosed", sev, "VULNERABLE",
                     f"X-AspNet-Version reveals the CLR version ({fw}).",
                     [f"X-AspNet-Version: {av}"],
                     "Set <httpRuntime enableVersionHeader=\"false\"/>. Versions before 4.x are out of support.")

        sf = r.headers.get("X-SourceFiles")
        if sf:
            path = sf
            mm = re.match(r"=\?UTF-8\?B\?(.+)\?=", sf, re.I)
            if mm:
                try:
                    path = base64.b64decode(mm.group(1)).decode("utf-8", "replace")
                except Exception:
                    pass
            self.add("X-SourceFiles physical path", "MEDIUM", "VULNERABLE",
                     "X-SourceFiles header leaks the physical path (debugging/IIS Express build in production).",
                     [f"X-SourceFiles: {sf}", f"Decoded: {path}"], "Deploy a Release build; do not run IIS Express.")

        internal = [f"{h}: {r.headers[h]}" for h in ("X-FEServer", "X-BEServer", "X-CalculatedBETarget",
                                                       "X-DiagInfo") if r.headers.get(h)]
        if internal:
            self.add("Internal server names in headers", "LOW", "VULNERABLE",
                     "Exchange/IIS headers expose internal server names.", internal,
                     "Strip X-FEServer/X-BEServer/X-DiagInfo at the edge.", tags=["exchange"])
        if r.headers.get("X-OWA-Version") or "/owa/" in r.url.lower():
            self.add("Microsoft Exchange detected", "INFO", "INFO", "Outlook Web App / Exchange endpoint found.",
                     [f"X-OWA-Version: {r.headers.get('X-OWA-Version', 'n/a')}", r.url], tags=["exchange"])
        if r.headers.get("MicrosoftSharePointTeamServices"):
            self.add("SharePoint detected", "INFO", "INFO", "SharePoint version header present.",
                     [f"MicrosoftSharePointTeamServices: {r.headers['MicrosoftSharePointTeamServices']}"])

        # aspnet_client/system_web/<version>/ exists (403) for installed frameworks.
        dir_base = self.http.baseline("/")
        found = []
        for v in data.ASPNET_CLIENT_VERSIONS:
            rr = self.http.get(f"aspnet_client/system_web/{v}/", root=True)
            if rr is not None and rr.status_code in (200, 403) and (dir_base is None or dir_base.status != rr.status_code):
                found.append(f"/aspnet_client/system_web/{v}/ -> HTTP {rr.status_code}")
        if found:
            self.add(".NET versions via aspnet_client", "INFO", "INFO",
                     "aspnet_client folders reveal installed .NET Framework versions.", found,
                     "Remove the aspnet_client folder if it is not used.", tags=["iis"])

    @check("tls", "TLS: certificate names, protocols, HTTP/2")
    def c_tls(self):
        if self.http.scheme != "https":
            self.add("TLS", "INFO", "INFO", "Target is plain HTTP, TLS checks skipped.")
            return
        sni = None if _is_ip(self.http.host) else self.http.host
        info = tools.tls_info(self.http.host, self.http.port, self.opts.timeout, sni)
        if info["error"]:
            self.add("TLS", "INFO", "ERROR", f"TLS handshake failed: {info['error']}")
            return
        ev = [f"Subject: {info['subject']}", f"Issuer: {info['issuer']}",
              f"Expires: {info['not_after']}", f"Protocol: {info['protocol']}"]
        if info["names"]:
            ev.append("Names: " + ", ".join(info["names"][:40]))
        self.add("TLS certificate", "INFO", "INFO",
                 f"Certificate lists {len(info['names'])} name(s). Use them for virtual host discovery.",
                 ev, tags=["tls-names"] if info["names"] else [])
        if info["alpn"] == "h2":
            self.add("HTTP/2 supported", "INFO", "INFO",
                     "The server negotiates HTTP/2 (ALPN h2). Relevant for HTTP/2 downgrade tunnelling tests.",
                     tags=["http2"])
        legacy = tools.legacy_tls_accepted(self.http.host, self.http.port, self.opts.timeout, sni)
        accepted = [k for k, v in legacy.items() if v]
        untested = [k for k, v in legacy.items() if v is None]
        if accepted:
            self.add("Legacy TLS accepted", "MEDIUM", "VULNERABLE",
                     f"Server accepts {', '.join(accepted)}.", accepted,
                     "Disable TLS 1.0/1.1 in SCHANNEL (registry or IIS Crypto).")
        elif untested:
            self.add("Legacy TLS", "INFO", "INFO",
                     f"Local OpenSSL cannot offer {', '.join(untested)}, so these were not tested. "
                     "Use testssl.sh or sslscan for a full TLS review.")
        else:
            self.add("Legacy TLS", "PASS", "PASS", "TLS 1.0 and 1.1 are rejected.")

    @check("host-header", "Host header handling: HTTPAPI 2.0 404 and HTTP.sys banner")
    def c_host_header(self):
        r = self._root_resp()
        bp = self.http.base_path or ""
        if r is not None and "Microsoft-HTTPAPI" in r.headers.get("Server", "") and r.status_code in (400, 404):
            self.add("HTTPAPI 2.0 404 on target", "MEDIUM", "INFO",
                     "IIS answered with an HTTP.sys (HTTPAPI) error: the Host you used is not bound to any site. "
                     "The applications are behind other host names.",
                     [f"HTTP {r.status_code} Server: {r.headers.get('Server')}"],
                     "Find the right host name (TLS certificate, DNS, vhost brute force) and rescan with it.",
                     references=[HT], tags=["httpapi-404"])
        bogus = rand_name() + ".invalid"
        rr = self.http.raw(f"GET {bp}/ HTTP/1.1\r\nHost: {bogus}\r\nConnection: close\r\n\r\n".encode())
        if rr is not None and "microsoft-httpapi" in rr.headers.get("server", "").lower() and rr.status == 404 \
                and r is not None and r.status_code != 404:
            self.add("Host-bound site", "INFO", "INFO",
                     "Unknown Host headers get an HTTPAPI 2.0 404, so this IP serves sites by host name. "
                     "Other virtual hosts may exist on the same server.",
                     [f"Host: {bogus} -> HTTP {rr.status} Server: {rr.headers.get('server')}"],
                     tags=["httpapi-404"])
        # Empty Host makes HTTP.sys answer itself, revealing its banner even if Server is stripped.
        rr = self.http.raw(f"GET {bp}/ HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n".encode())
        if rr is not None:
            srv = rr.headers.get("server", "")
            mm = re.search(r"Microsoft-HTTPAPI/[\d.]+", srv + rr.text, re.I)
            if mm:
                self.is_iis = True
                hidden = r is not None and "Microsoft" not in r.headers.get("Server", "")
                self.add("HTTP.sys banner", "LOW" if hidden else "INFO", "VULNERABLE" if hidden else "INFO",
                         "An empty Host header makes HTTP.sys reveal itself" +
                         (" even though the Server header is hidden on normal responses." if hidden else "."),
                         [f"HTTP {rr.status} {rr.reason}", f"Detected: {mm.group()}"],
                         "HTTP.sys errors cannot be customised; filter them at a reverse proxy or WAF if needed.",
                         tags=["iis"])

    @check("https-redirect", "HTTP to HTTPS redirect")
    def c_https_redirect(self):
        http_url = f"http://{self.http.host}" + (f":{self.http.port}" if self.http.scheme == "http"
                                                  and self.http.port != 80 else "") + (self.http.base_path or "") + "/"
        r = self.http.request("GET", http_url)
        if r is None:
            if self.http.scheme == "https":
                self.add("HTTPS redirect", "PASS", "PASS", "Plain HTTP is not reachable; site is HTTPS only.")
            else:
                self.add("HTTPS redirect", "INFO", "ERROR", "Could not request the HTTP site.")
            return
        loc = r.headers.get("Location", "")
        if r.status_code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
            if r.status_code in (301, 308):
                self.add("HTTPS redirect", "PASS", "PASS", f"HTTP redirects permanently to HTTPS ({r.status_code}).")
            else:
                self.add("Temporary HTTPS redirect", "LOW", "VULNERABLE",
                         f"HTTP redirects to HTTPS with a temporary {r.status_code}.",
                         [f"HTTP {r.status_code} Location: {loc}"], "Use a 301 redirect and HSTS.")
        else:
            self.add("No HTTPS redirect", "MEDIUM", "VULNERABLE",
                     "The site is served over plain HTTP without redirecting to HTTPS.",
                     [f"{http_url} -> HTTP {r.status_code}" + (f" Location: {loc}" if loc else "")],
                     "Redirect all HTTP to HTTPS (URL Rewrite) and set HSTS.")

    @check("security-headers", "Security response headers")
    def c_security_headers(self):
        r = self._root_resp()
        if r is None:
            return
        present = {k.lower() for k in r.headers}
        missing = []
        for h, why in data.SECURITY_HEADERS.items():
            if h == "Strict-Transport-Security" and not r.url.startswith("https://"):
                continue
            if h.lower() not in present:
                if h == "X-Frame-Options" and "frame-ancestors" in r.headers.get("Content-Security-Policy", ""):
                    continue
                missing.append(f"{h}: {why}")
        if missing:
            self.add("Missing security headers", "LOW", "VULNERABLE",
                     f"{len(missing)} recommended security header(s) are missing on {r.url}.", missing,
                     "Add them under <system.webServer><httpProtocol><customHeaders>.")
        else:
            self.add("Security headers", "PASS", "PASS", "All recommended security headers are present.")

    @check("cookies", "Cookie flags (Secure, HttpOnly, SameSite)")
    def c_cookies(self):
        r = self._root_resp()
        raw = self._set_cookies(r) if r is not None else []
        if not raw:
            for p in ("login.aspx", "Account/Login", "default.aspx"):
                rr = self.http.get(p, allow_redirects=True)
                if rr is not None:
                    raw = self._set_cookies(rr)
                    if raw:
                        break
        if not raw:
            self.add("Cookies", "INFO", "INFO", "No cookies were set on the pages requested.")
            return
        https = self.http.scheme == "https"
        issues, sev = [], "LOW"
        session_re = re.compile(r"^(ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXFORMSAUTH|\.AspNetCore\.|\.AspNet\.|ASPSESSIONID)", re.I)
        tags = []
        for c in raw:
            name = c.split("=", 1)[0].strip()
            attrs = [a.strip().lower() for a in c.split(";")[1:]]
            flags = []
            if https and "secure" not in attrs:
                flags.append("no Secure")
            if "httponly" not in attrs:
                flags.append("no HttpOnly")
            ss = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), None)
            if ss is None:
                flags.append("no SameSite")
            elif ss == "none" and "secure" not in attrs:
                flags.append("SameSite=None without Secure")
            if name.upper().startswith(".ASPXAUTH"):
                tags.append("aspxauth")
            if flags:
                if session_re.match(name) and ("no HttpOnly" in flags or "no Secure" in flags):
                    sev = "MEDIUM"
                issues.append(f"{name}: {', '.join(flags)}")
        if issues:
            self.add("Insecure cookie flags", sev, "VULNERABLE", f"{len(issues)} cookie(s) lack security attributes.",
                     issues, "<httpCookies httpOnlyCookies=\"true\" requireSSL=\"true\" sameSite=\"Lax\"/> "
                     "and the same on sessionState/forms elements.", tags=tags)
        else:
            self.add("Cookies", "PASS", "PASS", "All cookies have Secure, HttpOnly and SameSite.", tags=tags)

    @check("default-page", "Default IIS welcome page")
    def c_default_page(self):
        hits = []
        r = self._root_resp()
        if r is not None:
            for m in data.IIS_DEFAULT_PAGE_MARKERS:
                mm = re.search(m, r.text[:50000], re.I)
                if mm:
                    hits.append(f"Root page contains '{mm.group(0)}'")
        rr = self.http.get("iisstart.htm", root=True)
        if rr is not None and rr.status_code == 200 and re.search(r"IIS Windows|iisstart|Internet Information", rr.text, re.I):
            hits.append("/iisstart.htm is present")
        if hits:
            self.add("Default IIS page", "LOW", "VULNERABLE",
                     "The default IIS welcome content is reachable, which confirms IIS and often its version.",
                     hits, "Remove iisstart.htm and the default site content.", tags=["iis"])
        else:
            self.add("Default IIS page", "PASS", "PASS", "Default IIS welcome content not found.")

    @check("verbose-errors", "Verbose errors (ASP.NET YSOD, IIS detailed errors)")
    def c_verbose_errors(self):
        n = rand_name()
        probes = [f"{n}.aspx", f"{n}%3Cx%3E.aspx", f"{n}.txt", f"{n}.aspx?aspxerrorpath=/"]
        hits: Dict[str, List[str]] = {}
        for p in probes:
            r = self.http.get(p)
            if r is None:
                continue
            body = r.text[:200000]
            for label, rx in data.ERROR_MARKERS.items():
                m = re.search(rx, body)
                if m:
                    hits.setdefault(label, []).append(f"/{p} (HTTP {r.status_code}): {_clip(m.group(0))}")
        if not hits:
            self.add("Verbose errors", "PASS", "PASS", "Error pages do not reveal stack traces, versions or paths.")
            return
        serious = {"Stack trace", "Source code excerpt", "Physical path", "IIS detailed error"}
        sev = "MEDIUM" if serious & hits.keys() else "LOW"
        ev = [f"{k}: {v[0]}" for k, v in hits.items()]
        self.add("Verbose error pages", sev, "VULNERABLE",
                 f"Error responses disclose internal details ({', '.join(hits)}).", ev,
                 "<customErrors mode=\"RemoteOnly\"/> and <httpErrors errorMode=\"DetailedLocalOnly\"/>.",
                 tags=["verbose-errors"])

    @check("handlers", "Handler mappings for executable extensions")
    def c_handlers(self):
        rows = []
        php = False

        def probe(ext):
            r = self.http.get(f"{rand_name()}.{ext}")
            return ext, r

        for ext, r in self.parallel(probe, data.HANDLER_EXTENSIONS):
            if r is None:
                rows.append(f".{ext}: no response")
                continue
            body = r.text[:50000]
            if re.search(r"404\.7|configured to deny the file extension", body, re.I):
                kind = "blocked by request filtering (404.7)"
            elif re.search(r"404\.8|hidden segment", body, re.I):
                kind = "hidden segment (404.8)"
            elif re.search(r"No input file specified|PHP (Warning|Fatal)", body, re.I) or "php" in r.headers.get("X-Powered-By", "").lower():
                kind, php = "handled by PHP", True
            elif re.search(r"Server Error in '|The resource cannot be found", body, re.I):
                kind = "handled by ASP.NET"
            elif re.search(r"404\.3|MIME map", body, re.I):
                kind = "no handler or MIME map (404.3)"
            elif re.search(r"HTTP Error 404\.0|404 - File or directory not found", body, re.I):
                kind = "IIS static/default handler"
            elif r.status_code == 405:
                kind = "405, handler exists but GET not allowed"
            else:
                kind = "unclassified"
            rows.append(f".{ext}: HTTP {r.status_code}, {kind}")
        self.add("Extension handlers", "INFO", "INFO",
                 "How IIS treats non-existent files per extension (shows which handlers are mapped).",
                 rows, tags=["iis"])
        if php:
            self.add("PHP on IIS", "INFO", "INFO", "PHP is mapped on this IIS server; test PHP-specific issues too.")

    @check("debug", "ASP.NET debugging (DEBUG verb)")
    def c_debug(self):
        ev = []
        for p in (f"{rand_name()}.aspx", "default.aspx", ""):
            r = self.http.request("DEBUG", p, headers={"Command": "stop-debug", "Content-Length": "0"})
            if r is not None and r.status_code == 200 and r.text.strip() == "OK":
                ev.append(f"DEBUG /{p} with Command: stop-debug -> 200 OK")
                break
        if ev:
            self.add("ASP.NET debugging enabled", "MEDIUM", "VULNERABLE",
                     "The DEBUG verb is accepted, so compilation debug=\"true\" is set. Debug builds are slower and "
                     "leak more detail in errors.", ev, "<compilation debug=\"false\"/> and <deployment retail=\"true\"/>.")
        else:
            self.add("ASP.NET debugging", "PASS", "PASS", "The DEBUG verb is not accepted.")

    @check("methods", "HTTP methods and WebDAV (PUT test only with --intrusive)")
    def c_methods(self):
        r = self.http.request("OPTIONS", "")
        ev = []
        allowed = ""
        if r is not None:
            for h in ("Allow", "Public", "DAV", "MS-Author-Via"):
                if r.headers.get(h):
                    ev.append(f"{h}: {r.headers[h]}")
            allowed = (r.headers.get("Allow", "") + "," + r.headers.get("Public", "")).upper()
        advertised = sorted({m for m in data.DANGEROUS_METHODS if re.search(rf"\b{m}\b", allowed)})

        body = ('<?xml version="1.0"?><a:propfind xmlns:a="DAV:"><a:prop>'
                '<a:resourcetype/></a:prop></a:propfind>')
        pf = self.http.request("PROPFIND", "", data=body,
                               headers={"Depth": "0", "Content-Type": "text/xml"})
        if pf is not None and pf.status_code == 207:
            self.webdav = True
            ev.append("PROPFIND / -> 207 Multi-Status")
        if r is not None and r.headers.get("DAV"):
            self.webdav = True

        tr = self.http.request("TRACE", "", headers={"X-IISScan-Trace": "reflect-check"})
        if tr is not None and tr.status_code == 200 and "x-iisscan-trace" in tr.text.lower():
            self.add("TRACE enabled", "LOW", "VULNERABLE", "TRACE reflects request headers (Cross-Site Tracing).",
                     ["TRACE / -> 200 with reflected header"], "Deny TRACE in Request Filtering > HTTP Verbs.")

        if self.webdav:
            tags = ["webdav"]
            sev = "MEDIUM"
            detail = "WebDAV is enabled."
            if self.iis_version == "6.0":
                sev, tags = "CRITICAL", tags + ["cve-2017-7269"]
                detail += " IIS 6.0 with WebDAV is affected by CVE-2017-7269 (ScStoragePathFromUrl RCE)."
            self.add("WebDAV enabled", sev, "VULNERABLE", detail, ev,
                     "Uninstall the WebDAV Publishing role service unless it is required.",
                     references=[HT], tags=tags)
        elif advertised:
            self.add("Methods advertised", "INFO", "INFO",
                     "OPTIONS advertises risky methods, but WebDAV did not answer PROPFIND. IIS often lists "
                     "methods it does not actually allow.", ev)
        else:
            self.add("HTTP methods", "PASS", "PASS", "No WebDAV or risky methods detected.", ev)

        if not self.opts.intrusive:
            if self.webdav or "PUT" in advertised:
                self.log("PUT upload test skipped (enable --intrusive to try a harmless upload).")
            return
        name = rand_name() + ".txt"
        marker = "iisscan-put-test " + rand_name()
        put = self.http.request("PUT", name, data=marker, headers={"Content-Type": "text/plain"})
        if put is not None and put.status_code in (200, 201, 204):
            got = self.http.get(name)
            if got is not None and marker in got.text:
                ev2 = [f"PUT /{name} -> {put.status_code}, content readable at {got.url}"]
                tags = ["webdav-put"]
                sev = "HIGH"
                dest = name[:-4] + ".asp"
                mv = self.http.request("MOVE", name, headers={"Destination": self.http.url(dest), "Overwrite": "T"})
                if mv is not None and mv.status_code in (201, 204):
                    sev = "CRITICAL"
                    ev2.append(f"MOVE to /{dest} -> {mv.status_code} (executable extension)")
                    self.http.request("DELETE", dest)
                self.http.request("DELETE", name)
                self.add("Arbitrary file upload (PUT)", sev, "VULNERABLE",
                         "Files can be written to the web root with PUT.", ev2,
                         "Remove write permission for anonymous/WebDAV users and disable WebDAV.", tags=tags)
                return
        self.add("PUT upload", "PASS", "PASS", "PUT upload to the web root was refused.")

    @check("ms15-034", "HTTP.sys range header (MS15-034 / CVE-2015-1635)")
    def c_ms15_034(self):
        candidates = ["iisstart.png", "welcome.png", "iisstart.htm", ""]
        r = self._root_resp()
        if r is not None:
            for m in re.finditer(r'(?:src|href)="(/[^"?#]+\.(?:png|jpg|gif|css|js|ico))"', r.text[:100000], re.I):
                candidates.append(m.group(1).lstrip("/"))
                if len(candidates) > 8:
                    break
        verdict = None
        for p in dict.fromkeys(candidates):
            rr = self.http.get(p, root=True, headers={"Range": "bytes=0-18446744073709551615"})
            if rr is None:
                continue
            if rr.status_code == 416 and "Requested Range Not Satisfiable" in rr.text:
                verdict = ("vuln", p, rr)
                break
            if rr.status_code == 400 and re.search(r"invalid header name|Bad Request", rr.text, re.I):
                verdict = verdict or ("patched", p, rr)
        if verdict and verdict[0] == "vuln":
            self.add("MS15-034 (CVE-2015-1635)", "CRITICAL", "VULNERABLE",
                     "HTTP.sys answered 416 to an out-of-range Range header: the server is missing MS15-034 "
                     "(remote code execution / blue screen).",
                     [f"GET /{verdict[1]} Range: bytes=0-18446744073709551615 -> 416"],
                     "Apply MS15-034 (KB3042553). As a workaround disable IIS kernel caching.")
        elif verdict:
            self.add("MS15-034", "PASS", "PASS", "HTTP.sys rejected the oversized Range header (patched).")
        else:
            self.add("MS15-034", "PASS", "PASS", "No MS15-034 behaviour observed (or no static file served by HTTP.sys).")

    @check("internal-ip", "Internal IP / hostname disclosure (HTTP/1.0 without Host)")
    def c_internal_ip(self):
        ev = []
        r = self._root_resp()
        if r is not None:
            for h, v in r.headers.items():
                for ip in self._private_ips(v):
                    ev.append(f"Header {h}: {v} (normal request)")
        paths = list(data.REDIRECT_PROBE_PATHS)
        if self.http.base_path:
            paths.insert(0, self.http.base_path)
        paths += [(self.http.base_path or "") + "/" + p.strip("/")
                  for p, d in self.discovered.items() if d.get("dir")][:10]
        host_low = self.http.host.lower()
        for p in dict.fromkeys(paths):
            rr = self.http.raw(f"GET {p} HTTP/1.0\r\n\r\n".encode())
            if rr is None:
                continue
            for k, v in rr.header_list:
                ips = self._private_ips(v)
                if ips:
                    ev.append(f"GET {p} HTTP/1.0 -> {rr.status}, {k}: {v}")
                elif k.lower() in ("location", "content-location"):
                    h = (urlparse(v).hostname or "").lower()
                    if h and h != host_low and h not in self.target_ips and \
                            ("." not in h or h.endswith((".local", ".lan", ".corp", ".internal", ".intra", ".ad"))):
                        ev.append(f"GET {p} HTTP/1.0 -> {rr.status}, {k}: {v} (internal host name)")
            if rr.status in (301, 302, 303, 307):
                for ip in self._private_ips(rr.text[:4000]):
                    ev.append(f"GET {p} HTTP/1.0 -> {rr.status}, body links to {ip}")
        ev = list(dict.fromkeys(ev))
        if ev:
            self.add("Internal address disclosure", "MEDIUM", "VULNERABLE",
                     "IIS reveals internal IP addresses or host names (CVE-2000-0649 style, request without Host).",
                     ev, "Set alternateHostName (IIS 7+: system.webServer/serverRuntime alternateHostName) "
                     "and make redirects use relative or public URLs.", references=[HT], tags=["internal-ip"])
        else:
            self.add("Internal address disclosure", "PASS", "PASS",
                     "No internal IPs or host names in responses to HTTP/1.0 requests without Host." +
                     (" Note: raw-socket checks bypass the configured proxy." if self.opts.proxy else ""))

    @check("ntlm", "NTLM authentication information leak")
    def c_ntlm(self):
        type1 = "TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw=="
        targets = [(p, True) for p in data.NTLM_PATHS]
        targets += [(p, False) for p, d in self.discovered.items() if d.get("status") == 401][:10]
        for p, at_root in dict.fromkeys(targets):
            for scheme in ("NTLM", "Negotiate"):
                r = self.http.get(p, root=at_root, headers={"Authorization": f"{scheme} {type1}"})
                if r is None or r.status_code != 401:
                    break
                wa = r.headers.get("WWW-Authenticate", "")
                m = re.search(r"(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]{40,})", wa)
                if not m:
                    continue
                info = parse_ntlm_challenge(m.group(1))
                if not info:
                    continue
                ev = [f"Endpoint: /{p.lstrip('/')}"] + [f"{k}: {v}" for k, v in info.items()]
                tags = ["ntlm"]
                if any(x in p.lower() for x in ("ews", "owa", "ecp", "mapi", "rpc", "oab", "activesync", "autodiscover")):
                    tags.append("exchange")
                self.add("NTLM information disclosure", "LOW", "VULNERABLE",
                         "An NTLM challenge reveals the internal host name, domain and Windows build.", ev,
                         "Disable NTLM on internet-facing endpoints or use Kerberos/forms auth behind a gateway. "
                         "NTLM endpoints are also password-spraying targets.", tags=tags)
                return
        self.add("NTLM information disclosure", "PASS", "PASS", "No NTLM-authenticated endpoint found on common paths.")

    @check("discovery", "Content discovery (built-in IIS list or --wordlist)")
    def c_discovery(self):
        wl = self.opts.wordlist or str(data.DEFAULT_DISCOVERY_WORDLIST)
        try:
            with open(wl, encoding="utf-8", errors="ignore") as fh:
                words = [w.strip().lstrip("/") for w in fh if w.strip() and not w.startswith("#")]
        except OSError as exc:
            self.add("Content discovery", "INFO", "ERROR", f"Cannot read wordlist {wl}: {exc}")
            return
        words = list(dict.fromkeys(words))
        self.log(f"Content discovery: {len(words)} paths from {wl}")

        def probe(w):
            r = self.http.get(w)
            if r is None or self.http.is_soft404(w, r):
                return None
            if r.status_code not in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500):
                return None
            loc = r.headers.get("Location", "")
            is_dir = w.endswith("/") or (r.status_code in (301, 302, 307, 308)
                                          and urlparse(loc).path.rstrip("/").lower().endswith("/" + w.rstrip("/").lower())
                                          and loc.endswith("/"))
            return w, {"status": r.status_code, "length": len(r.content), "location": loc, "dir": is_dir,
                       "basic": "basic" in r.headers.get("WWW-Authenticate", "").lower()}

        hits = [h for h in self.parallel(probe, words) if h]
        for w, d in hits:
            self.discovered[w] = d
            if d["status"] == 401 or (d["status"] == 403 and (d["dir"] or "." not in w.rsplit("/", 1)[-1])):
                self.protected.add(w.rstrip("/"))
            if d["basic"]:
                self.basic_auth = True
            if d["status"] == 200 and w.lower().endswith(".aspx"):
                self.pages.append(w)
        if not hits:
            self.add("Content discovery", "INFO", "INFO", f"No paths from the wordlist ({len(words)}) were found.",
                     tags=["discovery"])
            return
        ev = [f"/{w} -> {d['status']}" + (f" -> {d['location']}" if d["location"] else "") +
              (" [protected]" if w.rstrip('/') in self.protected else "")
              for w, d in sorted(hits)][:80]
        self.add("Content discovery", "INFO", "INFO", f"{len(hits)} path(s) found out of {len(words)} tried.", ev,
                 tags=["discovery"] + (["basic-auth"] if self.basic_auth else []))
        if self.protected:
            self.add("Protected folders", "INFO", "INFO",
                     f"{len(self.protected)} path(s) require authentication or are forbidden; "
                     "they are tested for bypasses later.", sorted("/" + p for p in self.protected),
                     tags=["protected-dirs"] + (["basic-auth"] if self.basic_auth else []))

    @check("sensitive-files", "Sensitive files (web.config, backups, repos, settings)")
    def c_sensitive_files(self):
        def probe(row):
            path, desc, sev, sig = row
            r = self.http.get(path, stream=False)
            return row, r

        found, unconfirmed = [], []
        for (path, desc, sev, sig), r in self.parallel(probe, data.SENSITIVE_PATHS):
            if r is None or r.status_code != 200:
                continue
            ok = (r.content.startswith(sig) if isinstance(sig, bytes)
                  else bool(re.search(sig, r.text[:200000], re.I | re.M)) if sig else not self.http.is_soft404(path, r))
            if ok:
                found.append((path, desc, sev, r))
            elif not self.http.is_soft404(path, r):
                unconfirmed.append(f"/{path} -> 200 ({len(r.content)} bytes), content not recognised")
        for path, desc, sev, r in found:
            ev = [f"{r.url} -> 200 ({len(r.content)} bytes)"]
            if path.lower() == "robots.txt":
                entries = re.findall(r"(?im)^\s*disallow\s*:\s*(\S+)", r.text)
                ev += [f"Disallow: {e}" for e in entries[:30]]
                self.add("robots.txt", "INFO", "INFO", "robots.txt lists paths worth reviewing.", ev)
                continue
            tags = []
            if "config" in path.lower() or path.lower().startswith("appsettings"):
                tags.append("config-leak")
                for m in re.finditer(r'(?:assembly|assemblyIdentity\s+name)="([A-Za-z0-9_.]+)', r.text):
                    self.assemblies.add(m.group(1))
                if re.search(r"machineKey", r.text, re.I):
                    tags.append("machinekey")
                    ev.append("Contains a <machineKey> element")
                if re.search(r"connectionString|password=", r.text, re.I):
                    ev.append("Contains connection strings or passwords")
            self.add(f"Exposed: /{path}", sev if sev != "INFO" else "LOW", "VULNERABLE",
                     f"{desc} is publicly readable.", ev, f"Remove /{path} from the web root or block it.",
                     tags=tags)
        if unconfirmed:
            self.add("Unrecognised 200 responses", "INFO", "INFO",
                     "These sensitive paths returned 200 with unexpected content; review manually.", unconfirmed)
        if not found:
            self.add("Sensitive files", "PASS", "PASS", f"None of {len(data.SENSITIVE_PATHS)} sensitive paths were readable.")

    @check("aspnet-handlers", "ASP.NET diagnostic handlers (trace.axd, elmah.axd)")
    def c_aspnet_handlers(self):
        hit = False
        for path, desc, sev, sig in data.ASPNET_HANDLERS:
            r = self.http.get(path)
            if r is None:
                continue
            if r.status_code == 200 and re.search(sig, r.text[:200000], re.I):
                hit = True
                self.add(f"Exposed: /{path}", sev, "VULNERABLE", f"{desc}.", [f"{r.url} -> 200"],
                         "Disable it (<trace enabled=\"false\"/>, remove ELMAH/Glimpse handlers) or restrict "
                         "to localhost.", references=[HT, "https://www.rapid7.com/db/vulnerabilities/spider-asp-dot-net-trace-axd/"])
            elif r.status_code in (403, 500) and re.search(sig + r"|Trace Error|localOnly", r.text[:50000], re.I):
                self.add(f"/{path} present (restricted)", "INFO", "INFO",
                         f"{path} is mapped but refuses remote access.", [f"{r.url} -> {r.status_code}"])
        if not hit:
            self.add("ASP.NET diagnostic handlers", "PASS", "PASS", "trace.axd, elmah.axd and glimpse.axd are not exposed.")

    @check("telerik", "Telerik UI for ASP.NET AJAX handlers")
    def c_telerik(self):
        ev, sev_max, bodies = [], None, []
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        r = self._root_resp()
        version = None
        if r is not None:
            m = re.search(r"Telerik\.Web\.UI(?:, Version=|\.Skins.*?|_TSM_CombinedScripts_.*?Version%3d)?([\d]{4}\.[\d.]+)", r.text[:300000])
            if m:
                version = m.group(1)
            if "Telerik.Web.UI" in r.text[:300000]:
                ev.append("Root page references Telerik.Web.UI" + (f" (version {version})" if version else ""))
                sev_max = "INFO"
        for path, desc, sev, sig in data.TELERIK_PROBES:
            rr = self.http.get(path)
            if rr is not None and rr.status_code in (200, 500) and re.search(sig, rr.text[:100000], re.I) \
                    and not self.http.is_soft404(path.split("?")[0], rr):
                ev.append(f"/{path} -> {rr.status_code}: {desc}")
                bodies.append(rr)
                if sev_max is None or order.index(sev) < order.index(sev_max):
                    sev_max = sev
        if not ev:
            self.add("Telerik UI", "PASS", "PASS", "No Telerik handlers found.")
            return
        for b in bodies:
            for res in tools.badsecrets_carve(b.text, {}):
                ev.append(f"badsecrets: {res.get('description', {}).get('secret')} -> {res.get('secret')}")
                sev_max = "CRITICAL"
        self.add("Telerik UI detected", sev_max, "VULNERABLE" if sev_max != "INFO" else "INFO",
                 "Telerik UI for ASP.NET AJAX is installed. Older versions have pre-auth RCE (CVE-2017-11317, "
                 "CVE-2017-9248, CVE-2019-18935) and WebResource.axd?type=iec is affected by CVE-2025-3600.",
                 ev, "Update Telerik UI to the latest release, set custom encryption keys and remove unused handlers.",
                 references=[HT], tags=["telerik"])

    @check("dir-listing", "Directory listing")
    def c_dir_listing(self):
        dirs = [""] + data.COMMON_DIRS + [p.rstrip("/") for p, d in self.discovered.items()
                                          if d.get("dir") or d["status"] in (301, 302) and "." not in p]

        def probe(d):
            path = (d + "/") if d else ""
            r = self.http.get(path)
            if r is not None and r.status_code == 200 and any(re.search(m, r.text[:100000], re.I)
                                                               for m in data.DIR_LISTING_MARKERS):
                return r.url
            return None

        found = [u for u in self.parallel(probe, list(dict.fromkeys(dirs))) if u]
        if found:
            self.add("Directory listing enabled", "MEDIUM", "VULNERABLE",
                     "Directory browsing exposes file names.", found,
                     "<directoryBrowse enabled=\"false\"/> in web.config.", tags=["dir-listing"])
        else:
            self.add("Directory listing", "PASS", "PASS", "No directory listings found.")

    @check("bin-dll", "/bin assembly download (direct and cookieless (S(x)) path trick)")
    def c_bin_dll(self):
        root = self._root_resp()
        cl = self.http.get("(S(iisscan))/")
        dir_base = self.http.baseline("/")
        catch_all = dir_base is not None and dir_base.status == 200
        if not catch_all and cl is not None and root is not None and cl.status_code == root.status_code == 200 \
                and abs(len(cl.content) - len(root.content)) < max(200, len(root.content) * 0.2):
            self.add("Cookieless session paths accepted", "INFO", "INFO",
                     "ASP.NET strips (S(...)) path segments, which enables path-confusion tricks against request "
                     "filtering (for example /(S(X))/b/(S(X))in/App.dll).",
                     [f"{cl.url} -> {cl.status_code}"], tags=["cookieless"])
        names = list(dict.fromkeys(list(data.COMMON_BIN_DLLS) + [a + ".dll" for a in self.assemblies
                                                                  if not a.lower().startswith("system")]))
        paths = []
        for n in names:
            paths += [f"bin/{n}", f"(S(x))/b/(S(x))in/{n}"]

        def probe(p):
            r = self.http.get(p, stream=True)
            if r is None:
                return None
            try:
                head = next(r.iter_content(2), b"") if r.status_code == 200 else b""
            except Exception:
                head = b""
            finally:
                r.close()
            return (p, r.url) if head == b"MZ" else None

        hits = [h for h in self.parallel(probe, paths) if h]
        if hits:
            self.add("Application DLLs downloadable", "HIGH", "VULNERABLE",
                     "Assemblies from /bin can be downloaded and decompiled (secrets, endpoints, vulnerable code).",
                     [u for _, u in hits], "Keep /bin in hiddenSegments; patch ASP.NET; block (S(...)) segments at the WAF.",
                     references=[HT], tags=["bin-dll"])
        else:
            self.add("/bin assemblies", "PASS", "PASS",
                     f"None of {len(names)} common assemblies could be downloaded (direct or cookieless).")

    @check("auth-bypass", "Protected folder bypass (NTFS $INDEX_ALLOCATION, ..%2f)")
    def c_auth_bypass(self):
        candidates = set(self.protected)

        def probe_dir(d):
            r = self.http.get(d + "/")
            return d if r is not None and r.status_code in (401, 403) else None

        for d in self.parallel(probe_dir, [d for d in data.COMMON_DIRS if d not in candidates]):
            if d:
                candidates.add(d)
        if not candidates:
            self.add("Auth bypass", "INFO", "INFO", "No protected folders found to test.")
            return
        self.log(f"Testing bypasses on {len(candidates)} protected path(s)")

        def probe(d):
            out = []
            name = d.rsplit("/", 1)[-1]
            parent = d[: -len(name)]
            variants = [f"{parent}{name}:$i30:$INDEX_ALLOCATION/", f"{parent}{name}::$INDEX_ALLOCATION/",
                        f"{rand_name()}/..%2f{d}/"]
            for v in variants:
                r = self.http.get(v)
                if r is not None and r.status_code == 200 and not self.http.is_soft404(v, r):
                    out.append(f"/{v} -> 200 ({len(r.content)} bytes), /{d}/ is protected")
            return out

        hits = [x for res in self.parallel(probe, sorted(candidates)[:25]) if res for x in res]
        if hits:
            self.add("Authentication bypass", "HIGH", "VULNERABLE",
                     "A protected folder is reachable through an NTFS stream or encoded-slash path variant.", hits,
                     "Patch IIS, deny ':' and '%2f' in Request Filtering and enforce authorisation in the application.",
                     references=[HT], tags=["auth-bypass"])
        else:
            self.add("Authentication bypass", "PASS", "PASS",
                     f"No bypass worked on {min(len(candidates), 25)} protected path(s).", tags=["protected-dirs"])

    @check("machinekey", "ViewState and known machine keys (badsecrets)")
    def c_machinekey(self):
        have_bs = tools.badsecrets_available()
        pages = ["", "default.aspx", "login.aspx", "Account/Login.aspx"] + self.pages
        seen, results, unenc, no_mac_hint = set(), [], [], []
        vs_found = 0
        for p in list(dict.fromkeys(pages))[: self.opts.max_pages + 4]:
            r = self.http.get(p, allow_redirects=True)
            if r is None or r.status_code != 200 or r.url in seen:
                continue
            seen.add(r.url)
            body = r.text[:500000]
            vs = re.search(r'id="__VIEWSTATE"\s+value="([^"]*)"', body) or \
                re.search(r'name="__VIEWSTATE"[^>]*value="([^"]*)"', body)
            if vs and vs.group(1):
                vs_found += 1
                encrypted = "__VIEWSTATEENCRYPTED" in body
                try:
                    raw = base64.b64decode(vs.group(1) + "==")
                except Exception:
                    raw = b""
                if not encrypted and raw[:2] == b"\xff\x01":
                    unenc.append(f"{r.url}: ViewState is readable ({len(raw)} bytes decoded)")
            cookies = {c.name: c.value for c in r.cookies}
            if have_bs:
                for res in tools.badsecrets_carve(body, cookies):
                    d = res.get("description", {})
                    results.append(f"{r.url}: {d.get('product')} uses a known {d.get('secret')} -> {res.get('secret')}")
        tags = ["viewstate"] if vs_found else []
        if results:
            self.add("Known machine key / secret", "CRITICAL", "VULNERABLE",
                     "badsecrets matched a publicly known key. ViewState deserialisation gives remote code "
                     "execution and auth cookies can be forged.", results,
                     "Generate new unique machineKey values (or Data Protection keys) and rotate all sessions.",
                     references=[HT], tags=tags + ["machinekey"])
        if unenc:
            self.add("Unencrypted ViewState", "LOW", "VULNERABLE",
                     "ViewState is only base64 encoded; its contents can be read.", unenc,
                     "<pages viewStateEncryptionMode=\"Always\"/> and keep enableViewStateMac on.", tags=tags)
        if not have_bs:
            self.add("badsecrets not installed", "INFO", "INFO",
                     "Known machine-key detection was skipped. pip install badsecrets (included in Docker).")
        elif not results:
            self.add("Machine keys", "PASS", "PASS",
                     f"{len(seen)} page(s) checked, {vs_found} with ViewState, no known keys found.", tags=tags)

    @check("tilde", "IIS tilde (~) 8.3 shortname disclosure (native + shortscan)")
    def c_tilde(self):
        native = self._tilde_native()
        if native:
            self.log("Native tilde check: vulnerable (" + native + ")")
        path = None
        if self.opts.shortscan:
            path = self.opts.shortscan_path or tools.find_shortscan()
        ss = None
        if path:
            self.log(f"Running shortscan ({path}), this can take several minutes...")
            hdrs = dict(self.opts.headers or {})
            hdrs.setdefault("User-Agent", self.http.session.headers.get("User-Agent"))

            def on_line(rec):
                if rec.get("type") == "result":
                    self.log("shortscan: %s%s%s  %s" % (rec.get("shortfile"), rec.get("shorttilde"),
                                                       rec.get("shortext"), rec.get("fullname") or rec.get("partname")))

            ss = tools.run_shortscan(path, self.http.base_url, hdrs, self.opts.shortscan_timeout,
                                     self.opts.timeout, self.cancel, on_line,
                                     concurrency=min(20, max(1, self.opts.threads * 2)))
            if ss.get("error") == "cancelled":
                raise ScanCancelled()
        vulnerable = bool(native) or bool(ss and ss.get("vulnerable"))
        ev = []
        if native:
            ev.append(f"Native check: {native}")
        if ss:
            if ss.get("vulnerable") is not None:
                ev.append(f"shortscan: {'vulnerable' if ss['vulnerable'] else 'not vulnerable'}")
            for rec in ss["results"]:
                short = f"{rec.get('shortfile')}{rec.get('shorttilde')}{rec.get('shortext')}"
                where = rec.get("baseurl", "")
                if rec.get("fullmatch") and rec.get("fullname"):
                    ev.append(f"{short:<14} {where}{rec['fullname']}  (full name confirmed)")
                else:
                    ev.append(f"{short:<14} {where}{rec.get('partname', '')}  (partial, complete manually)")
            st = ss.get("stats") or {}
            if st:
                ev.append(f"shortscan: {st.get('requests')} requests, {st.get('retries')} retries")
            if ss.get("error"):
                ev.append(f"shortscan: {ss['error']}")
        if vulnerable:
            n = len(ss["results"]) if ss else 0
            self.add("Tilde shortname disclosure", "MEDIUM", "VULNERABLE",
                     "IIS discloses 8.3 short names of files and folders" +
                     (f"; shortscan identified {n} item(s)." if ss else "."), ev,
                     "Disable 8.3 names (fsutil behavior set disable8dot3 1), then strip existing short names "
                     "(fsutil 8dot3name strip /s /v C:\\inetpub). Block '~' in request filtering.",
                     references=[HT, "https://github.com/bitquark/shortscan"], tags=["tilde"])
        elif ss and ss.get("error") and ss.get("vulnerable") is None:
            self.add("Tilde shortname disclosure", "INFO", "ERROR", "shortscan did not complete.", ev)
        else:
            self.add("Tilde shortname disclosure", "PASS", "PASS",
                     "Not vulnerable (or no 8.3 names exist)" + (", confirmed by shortscan." if ss else "."), ev)
        if not path and self.opts.shortscan:
            self.add("shortscan not installed", "INFO", "INFO",
                     "Only the built-in detection ran; enumeration of names needs shortscan.", [],
                     "go install github.com/bitquark/shortscan/cmd/shortscan@v0.9.2 (included in Docker).")

    def _tilde_native(self) -> Optional[str]:
        """Detection logic from shortscan: requests for *~1* differ from requests
        for *~5..9* (which never exist) and from *~0*."""
        base = (self.http.base_path or "") + "/"
        for suffix in ("/", "", "/.aspx", "?aspxerrorpath=/"):
            for method in ("OPTIONS", "GET", "HEAD", "DEBUG", "TRACE", "POST"):
                negs = set()
                for i in range(3):
                    r = self.http.request(method, f"{base}*{5 + i}*{suffix}", root=True)
                    if r is None:
                        negs = None
                        break
                    negs.add(r.status_code)
                if not negs or len(negs) != 1:
                    continue
                neg = negs.pop()
                for i in (1, 2):
                    r = self.http.request(method, f"{base}*~{i}*{suffix}", root=True)
                    if r is None or r.status_code == neg:
                        continue
                    r0 = self.http.request(method, f"{base}*~0*{suffix}", root=True)
                    if r0 is not None and r0.status_code != r.status_code:
                        return f"{method} {base}*~{i}*{suffix} -> {r.status_code}, *~0* and *N* -> {neg}"
        return None


# ── NTLM type 2 parsing ───────────────────────────────────────────────────────

def parse_ntlm_challenge(b64: str) -> Optional[Dict[str, str]]:
    try:
        msg = base64.b64decode(b64)
    except Exception:
        return None
    if msg[:8] != b"NTLMSSP\x00" or len(msg) < 48 or struct.unpack("<I", msg[8:12])[0] != 2:
        return None
    out = {}
    flags = struct.unpack("<I", msg[20:24])[0]
    tlen, _, toff = struct.unpack("<HHI", msg[12:20])
    unicode = bool(flags & 0x1)

    def dec(b):
        return b.decode("utf-16-le" if unicode else "latin-1", "replace")

    if tlen:
        out["Target name"] = dec(msg[toff:toff + tlen])
    ilen, _, ioff = struct.unpack("<HHI", msg[40:48])
    names = {1: "NetBIOS computer", 2: "NetBIOS domain", 3: "DNS computer", 4: "DNS domain", 5: "DNS forest"}
    pos, end = ioff, ioff + ilen
    while pos + 4 <= end and pos + 4 <= len(msg):
        av_id, av_len = struct.unpack("<HH", msg[pos:pos + 4])
        if av_id == 0:
            break
        val = msg[pos + 4: pos + 4 + av_len]
        if av_id in names:
            out[names[av_id]] = val.decode("utf-16-le", "replace")
        pos += 4 + av_len
    if flags & 0x02000000 and len(msg) >= 56:
        major, minor, build = msg[48], msg[49], struct.unpack("<H", msg[50:52])[0]
        out["Windows version"] = f"{major}.{minor} build {build}"
    return out or None


def _is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


def _clip(s: str, n: int = 160) -> str:
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 3] + "..."
