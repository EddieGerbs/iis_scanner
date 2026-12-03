"""HTTP layer: a requests session for normal probes, raw sockets for requests
that requests cannot send (HTTP/1.0 without Host, malformed headers), and a
soft-404 baseline so catch-all pages are not reported as findings.
"""

import difflib
import random
import socket
import ssl
import string
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")


class ScanCancelled(Exception):
    pass


def rand_name(n: int = 10) -> str:
    return "iisscan" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


@dataclass
class RawResponse:
    status: int
    reason: str
    headers: Dict[str, str]
    header_list: List[Tuple[str, str]]
    body: bytes
    raw: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class Baseline:
    status: int
    length: int
    sample: str
    location: str = ""


@dataclass
class HttpConfig:
    url: str
    timeout: float = 10
    verify_ssl: bool = False
    proxy: Optional[str] = None
    user_agent: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    threads: int = 10
    delay: float = 0.0


class Http:
    def __init__(self, cfg: HttpConfig, cancel: Optional[threading.Event] = None):
        url = cfg.url.strip()
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        self.cfg = cfg
        self.base_url = url.rstrip("/")
        p = urlparse(self.base_url)
        self.scheme = p.scheme
        self.host = p.hostname or ""
        self.port = p.port or (443 if p.scheme == "https" else 80)
        self.netloc = p.netloc
        self.base_path = p.path.rstrip("/")   # app sub-path, may be ""
        self.cancel = cancel or threading.Event()
        self.request_count = 0
        self._lock = threading.Lock()
        self._baselines: Dict[str, Baseline] = {}

        s = requests.Session()
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=max(cfg.threads, 4), max_retries=0)
        s.mount("http://", adapter)
        s.mount("https://", adapter)
        s.headers.update({
            "User-Agent": cfg.user_agent or DEFAULT_UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        })
        s.headers.update(cfg.headers or {})
        if cfg.proxy:
            s.proxies = {"http": cfg.proxy, "https": cfg.proxy}
        s.verify = cfg.verify_ssl
        self.session = s

    # ── URL helpers ──────────────────────────────────────────────────────────

    def url(self, path: str = "", root: bool = False) -> str:
        """Build a URL. Paths are relative to the target's sub-path unless
        root=True. The path is used as-is (no normalisation), so payloads such
        as ..%2f, ::$INDEX_ALLOCATION and *~1* reach the server unchanged."""
        origin = f"{self.scheme}://{self.netloc}"
        prefix = "" if root else self.base_path
        if not path:
            return origin + prefix + "/"
        if path.startswith("/"):
            path = path[1:]
        return f"{origin}{prefix}/{path}"

    def _tick(self):
        if self.cancel.is_set():
            raise ScanCancelled()
        with self._lock:
            self.request_count += 1
        if self.cfg.delay:
            time.sleep(self.cfg.delay)

    # ── requests-based probes ─────────────────────────────────────────────────

    def request(self, method: str, path: str = "", root: bool = False,
                allow_redirects: bool = False, stream: bool = False,
                **kw) -> Optional[requests.Response]:
        self._tick()
        url = path if path.startswith(("http://", "https://")) else self.url(path, root=root)
        try:
            req = requests.Request(method, url, **kw)
            prep = self.session.prepare_request(req)
            # Keep the path exactly as given (requests would re-quote some characters).
            if not path.startswith(("http://", "https://")):
                prep.url = url
            return self.session.send(prep, timeout=self.cfg.timeout,
                                     allow_redirects=allow_redirects,
                                     stream=stream, verify=self.cfg.verify_ssl,
                                     proxies=self.session.proxies)
        except requests.RequestException:
            return None
        except (ValueError, UnicodeError):
            return None

    def get(self, path: str = "", **kw) -> Optional[requests.Response]:
        return self.request("GET", path, **kw)

    # ── raw socket probes ────────────────────────────────────────────────────

    def raw(self, request: bytes, sni: bool = True, read_limit: int = 65536,
            alpn: Optional[List[str]] = None) -> Optional[RawResponse]:
        """Send raw bytes over TCP (TLS for https). Bypasses any proxy."""
        self._tick()
        sock = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.cfg.timeout)
            if self.scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                if alpn:
                    ctx.set_alpn_protocols(alpn)
                server_hostname = self.host if sni and not _is_ip(self.host) else None
                sock = ctx.wrap_socket(sock, server_hostname=server_hostname)
            sock.sendall(request)
            data = b""
            while len(data) < read_limit:
                try:
                    chunk = sock.recv(8192)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
                if _response_complete(data):
                    break
            return parse_raw(data) if data else None
        except (OSError, ssl.SSLError):
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    # ── soft-404 baseline ────────────────────────────────────────────────────

    def baseline(self, kind: str) -> Optional[Baseline]:
        """Response to a path that cannot exist. kind is an extension such as
        '.aspx' or '' for an extensionless file, '/' for a directory."""
        if kind in self._baselines:
            return self._baselines[kind]
        name = rand_name()
        path = name + "/" if kind == "/" else name + kind
        r = self.get(path)
        b = None
        if r is not None:
            b = Baseline(r.status_code, len(r.content), r.text[:3000],
                         r.headers.get("Location", ""))
        self._baselines[kind] = b
        return b

    def is_soft404(self, path: str, resp: requests.Response) -> bool:
        """True if resp looks like the server's 'not found' response for paths
        of this shape (catch-all pages, custom 404s returning 200, redirects to
        a login or error page)."""
        if resp.status_code == 404:
            return True
        kind = _path_kind(path)
        b = self.baseline(kind)
        if b is None or b.status != resp.status_code:
            return False
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location", "")
            return _strip_name(loc) == _strip_name(b.location)
        if abs(len(resp.content) - b.length) <= max(32, b.length * 0.05):
            return True
        ratio = difflib.SequenceMatcher(None, resp.text[:3000], b.sample).quick_ratio()
        return ratio > 0.92


# ── helpers ──────────────────────────────────────────────────────────────────

def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return True
    except OSError:
        return False


def _path_kind(path: str) -> str:
    p = path.split("?", 1)[0]
    if p.endswith("/"):
        return "/"
    last = p.rsplit("/", 1)[-1]
    if "." in last:
        return "." + last.rsplit(".", 1)[-1].lower()
    return ""


def _strip_name(loc: str) -> str:
    """Remove the random probe name from a redirect target so redirects to the
    same login/error page compare equal."""
    import re
    return re.sub(r"iisscan[a-z0-9]+|[^/?=&]*$", "", loc.lower())


def _response_complete(data: bytes) -> bool:
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return False
    lower = head.lower()
    for line in lower.split(b"\r\n"):
        if line.startswith(b"content-length:"):
            try:
                return len(body) >= int(line.split(b":", 1)[1].strip())
            except ValueError:
                return False
    if b"transfer-encoding: chunked" in lower:
        return body.endswith(b"0\r\n\r\n")
    return False


def parse_raw(data: bytes) -> Optional[RawResponse]:
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None
    parts = lines[0].split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        return None
    reason = parts[2] if len(parts) > 2 else ""
    header_list, headers = [], {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            header_list.append((k.strip(), v.strip()))
            headers[k.strip().lower()] = v.strip()
    return RawResponse(status, reason, headers, header_list, body, data)
