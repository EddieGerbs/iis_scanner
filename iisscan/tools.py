"""Third-party integrations: shortscan (tilde enumeration), badsecrets (known
ASP.NET machine keys and other framework secrets) and TLS certificate parsing.
All are optional; the scanner reports when one is unavailable."""

import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional


# ── shortscan ─────────────────────────────────────────────────────────────────

def find_shortscan() -> Optional[str]:
    env = os.environ.get("SHORTSCAN_PATH")
    if env and os.access(env, os.X_OK):
        return env
    found = shutil.which("shortscan")
    if found:
        return found
    candidates = [
        os.path.expanduser("~/go/bin/shortscan"),
        os.path.join(os.environ.get("GOPATH", ""), "bin", "shortscan") if os.environ.get("GOPATH") else "",
        "/usr/local/bin/shortscan",
        "/usr/local/go/bin/shortscan",
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def shortscan_version(path: str) -> str:
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10)
        line = (out.stdout or out.stderr).strip().splitlines()
        return line[0] if line else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def run_shortscan(path: str, url: str, headers: Dict[str, str], timeout_total: int,
                  request_timeout: float, cancel: threading.Event,
                  on_line: Optional[Callable[[dict], None]] = None,
                  concurrency: int = 20, patience: int = 0) -> dict:
    """Run shortscan with JSON output and stream parsed records.
    Returns {"vulnerable": bool|None, "results": [...], "stats": {...},
             "error": str|None, "server": str}."""
    cmd = [path, "--output", "json", "--fullurl", "--concurrency", str(concurrency),
           "--timeout", str(max(1, int(request_timeout))), "--patience", str(patience)]
    for k, v in (headers or {}).items():
        cmd += ["--header", f"{k}: {v}"]
    cmd.append(url.rstrip("/") + "/")

    out = {"vulnerable": None, "results": [], "stats": {}, "error": None, "server": "", "raw": []}
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
    except OSError as exc:
        out["error"] = f"could not start shortscan: {exc}"
        return out

    deadline = time.monotonic() + timeout_total

    def killer():
        while proc.poll() is None:
            if cancel.is_set() or time.monotonic() > deadline:
                proc.kill()
                return
            time.sleep(0.5)

    threading.Thread(target=killer, daemon=True).start()

    for line in proc.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            out["raw"].append(line)
            continue
        t = rec.get("type")
        if t == "status":
            # One status record per scanned URL (shortscan recurses into dirs).
            if rec.get("vulnerable"):
                out["vulnerable"] = True
            elif out["vulnerable"] is None:
                out["vulnerable"] = False
            out["server"] = out["server"] or rec.get("server", "")
        elif t == "result":
            out["results"].append(rec)
        elif t == "statistics":
            out["stats"] = rec
        if on_line:
            on_line(rec)
    proc.wait()
    if cancel.is_set():
        out["error"] = "cancelled"
    elif time.monotonic() > deadline:
        out["error"] = f"timed out after {timeout_total}s (partial results kept)"
    elif proc.returncode not in (0, None) and out["vulnerable"] is None:
        out["error"] = "shortscan exited with code %s: %s" % (proc.returncode, " ".join(out["raw"][-3:]))
    return out


# ── badsecrets ────────────────────────────────────────────────────────────────

def badsecrets_available() -> bool:
    try:
        import badsecrets.base  # noqa: F401
        return True
    except Exception:
        return False


def badsecrets_carve(body: str, cookies: Dict[str, str]) -> List[dict]:
    """Return badsecrets SecretFound results for a page body and its cookies."""
    try:
        from badsecrets.base import carve_all_modules
    except Exception:
        return []
    results = []
    try:
        r = carve_all_modules(body=body or None, cookies=cookies or None)
        if r:
            results.extend(x for x in r if x.get("type") == "SecretFound")
    except Exception:
        pass
    return results


def badsecrets_identify(body: str, cookies: Dict[str, str]) -> List[dict]:
    """IdentifyOnly results (framework artefacts found, key not known)."""
    try:
        from badsecrets.base import carve_all_modules
        r = carve_all_modules(body=body or None, cookies=cookies or None) or []
        return [x for x in r if x.get("type") == "IdentifyOnly"]
    except Exception:
        return []


# ── TLS ───────────────────────────────────────────────────────────────────────

def tls_info(host: str, port: int, timeout: float, sni: Optional[str]) -> dict:
    """Certificate names, negotiated protocol and ALPN (h2 support)."""
    info = {"names": [], "subject": "", "issuer": "", "not_after": "", "protocol": "",
            "alpn": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                der = s.getpeercert(binary_form=True)
                info["protocol"] = s.version() or ""
                info["alpn"] = s.selected_alpn_protocol()
        info.update(_parse_cert(der))
    except (OSError, ssl.SSLError, ValueError) as exc:
        info["error"] = str(exc)
    return info


def _parse_cert(der: bytes) -> dict:
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_der_x509_certificate(der)
        names = []
        try:
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            names += [a.value for a in cn]
        except Exception:
            pass
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names += san.value.get_values_for_type(x509.DNSName)
        except Exception:
            pass
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        return {"names": sorted(set(names)), "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(), "not_after": na.isoformat()}
    except ImportError:
        pass
    # Fallback: the stdlib decoder needs a file.
    import tempfile
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        name = fh.name
    try:
        d = ssl._ssl._test_decode_cert(name)  # type: ignore[attr-defined]
    finally:
        os.unlink(name)
    names = [v for k, v in d.get("subjectAltName", ()) if k == "DNS"]
    for rdn in d.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                names.append(v)
    return {"names": sorted(set(names)), "subject": str(d.get("subject", "")),
            "issuer": str(d.get("issuer", "")), "not_after": d.get("notAfter", "")}


def legacy_tls_accepted(host: str, port: int, timeout: float, sni: Optional[str]) -> Dict[str, Optional[bool]]:
    """Try TLS 1.0 and 1.1 handshakes. None means the local OpenSSL cannot test it."""
    out: Dict[str, Optional[bool]] = {}
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except (ValueError, ssl.SSLError):
            out[name] = None
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni) as s:
                    out[name] = s.version() == name
        except ssl.SSLError as exc:
            # "no protocols available" / "unsupported protocol" raised locally.
            msg = str(exc).lower()
            out[name] = None if "no protocols available" in msg or "no ciphers available" in msg else False
        except OSError:
            out[name] = False
    return out
