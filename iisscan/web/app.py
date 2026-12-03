"""Optional web UI. Same scanner and report code as the CLI; scans run in
background threads and are saved as JSON under <data>/scans/.

There is no login by design: bind to 127.0.0.1 (the default) or put it behind
an authenticating reverse proxy. It is sub-path aware via X-Forwarded-Prefix.
"""

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Dict

from flask import Flask, Response, abort, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .. import __version__, data as scandata, tools
from ..models import MANUAL_STATES
from ..report import ScanRecord, counts, scan_id, to_html, to_json, to_markdown
from ..scanner import CHECK_ORDER, CHECKS, ScanOptions, Scanner

ID_RE = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$")


class ScanManager:
    def __init__(self, data_dir: str, max_concurrent: int = 2):
        self.dir = Path(data_dir) / "scans"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.records: Dict[str, ScanRecord] = {}
        self.cancels: Dict[str, threading.Event] = {}
        self.slots = threading.Semaphore(max(1, max_concurrent))
        self._last_save: Dict[str, float] = {}
        for f in self.dir.glob("*.json"):
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if doc.get("status") in ("queued", "running"):
                doc["status"] = "interrupted"
                doc["error"] = "the server restarted while this scan was running"
                f.write_text(json.dumps(doc), encoding="utf-8")
            rec = ScanRecord(doc["id"], doc.get("target", ""), doc.get("options", {}))
            rec.doc = doc
            self.records[doc["id"]] = rec

    def path(self, sid: str) -> Path:
        return self.dir / f"{sid}.json"

    def save(self, sid: str, force: bool = False):
        now = time.monotonic()
        if not force and now - self._last_save.get(sid, 0) < 1.0:
            return
        self._last_save[sid] = now
        rec = self.records.get(sid)
        if rec is None:
            return
        with self.lock:
            tmp = self.path(sid).with_suffix(".tmp")
            tmp.write_text(json.dumps(rec.doc, default=str), encoding="utf-8")
            os.replace(tmp, self.path(sid))

    def start(self, opts: ScanOptions) -> str:
        sid = scan_id()
        rec = ScanRecord(sid, opts.url, opts.to_dict())
        cancel = threading.Event()
        with self.lock:
            self.records[sid] = rec
            self.cancels[sid] = cancel
        self.save(sid, force=True)

        def emit(ev, payload):
            rec(ev, payload)
            self.save(sid, force=ev in ("start", "done"))

        def worker():
            with self.slots:
                if cancel.is_set():
                    rec.doc.update(status="cancelled", finished=rec.doc["created"])
                    self.save(sid, force=True)
                    return
                try:
                    Scanner(opts, emit=emit, cancel=cancel).run()
                except Exception as exc:   # keep the record consistent on crashes
                    rec.doc.update(status="error", error=f"{exc.__class__.__name__}: {exc}")
                    self.save(sid, force=True)
            self.cancels.pop(sid, None)

        threading.Thread(target=worker, daemon=True, name=f"scan-{sid}").start()
        return sid

    def cancel(self, sid: str) -> bool:
        ev = self.cancels.get(sid)
        if ev:
            ev.set()
            return True
        return False

    def delete(self, sid: str):
        self.cancel(sid)
        with self.lock:
            self.records.pop(sid, None)
            try:
                self.path(sid).unlink()
            except FileNotFoundError:
                pass

    def summaries(self):
        out = []
        for rec in self.records.values():
            d = rec.doc
            out.append({"id": d["id"], "target": d["target"], "status": d["status"], "created": d["created"],
                        "finished": d.get("finished"), "counts": counts(d["findings"])})
        return sorted(out, key=lambda x: x["id"], reverse=True)


def available_wordlists():
    lists = {"builtin": str(scandata.DEFAULT_DISCOVERY_WORDLIST)}
    wdir = os.environ.get("IISSCAN_WORDLIST_DIR", "/opt/wordlists")
    if os.path.isdir(wdir):
        for f in sorted(os.listdir(wdir)):
            if f.endswith(".txt"):
                lists[f] = os.path.join(wdir, f)
    return lists


def create_app(data_dir: str = None) -> Flask:
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    app.config["JSON_SORT_KEYS"] = False
    data_dir = data_dir or os.environ.get("IISSCAN_DATA", "data")
    mgr = ScanManager(data_dir, int(os.environ.get("IISSCAN_MAX_CONCURRENT", "2")))
    app.extensions["scans"] = mgr

    def get_rec(sid):
        if not ID_RE.match(sid):
            abort(404)
        rec = mgr.records.get(sid)
        if rec is None:
            abort(404)
        return rec

    def require_json():
        # Mutating requests must be JSON, which forces a CORS preflight and
        # stops other sites from driving the scanner through the browser.
        if not request.is_json:
            abort(415)

    @app.after_request
    def headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", version=__version__)

    @app.get("/scans/<sid>")
    def scan_page(sid):
        get_rec(sid)
        return render_template("scan.html", version=__version__, sid=sid)

    @app.get("/api/info")
    def info():
        ss = tools.find_shortscan()
        return jsonify({
            "version": __version__,
            "shortscan": {"path": ss, "version": tools.shortscan_version(ss) if ss else None},
            "badsecrets": tools.badsecrets_available(),
            "wordlists": list(available_wordlists().keys()),
            "checks": [{"id": c, "title": CHECKS[c][0], "intrusive": CHECKS[c][2]} for c in CHECK_ORDER],
            "manual_states": MANUAL_STATES,
        })

    @app.get("/api/scans")
    def list_scans():
        return jsonify(mgr.summaries())

    @app.post("/api/scans")
    def new_scan():
        require_json()
        body = request.get_json(silent=True) or {}
        url = str(body.get("url", "")).strip()
        if not re.match(r"^https?://[^\s/$.?#][^\s]*$", url, re.I):
            return jsonify({"error": "Enter a full http:// or https:// URL."}), 400
        headers = {}
        for line in str(body.get("headers", "")).splitlines():
            if line.strip():
                if ":" not in line:
                    return jsonify({"error": f"Invalid header line: {line}"}), 400
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        checks = [c for c in body.get("checks") or [] if c in CHECKS] or None
        wl = available_wordlists().get(str(body.get("wordlist") or "builtin"))
        if wl is None:
            return jsonify({"error": "Unknown wordlist."}), 400

        def num(key, default, lo, hi, cast=float):
            try:
                return max(lo, min(hi, cast(body.get(key, default))))
            except (TypeError, ValueError):
                return default

        proxy = str(body.get("proxy") or "").strip() or None
        if proxy and not re.match(r"^(https?|socks5h?)://", proxy):
            return jsonify({"error": "Proxy must start with http://, https:// or socks5://"}), 400
        opts = ScanOptions(
            url=url, timeout=num("timeout", 10, 1, 120), verify_ssl=bool(body.get("verify_ssl")),
            proxy=proxy, user_agent=str(body.get("user_agent") or "").strip() or None, headers=headers,
            threads=num("threads", 10, 1, 50, int), delay=num("delay", 0, 0, 10),
            checks=checks, intrusive=bool(body.get("intrusive")), shortscan=bool(body.get("shortscan", True)),
            shortscan_timeout=num("shortscan_timeout", 900, 30, 7200, int), wordlist=wl,
            discovery=bool(body.get("discovery", True)), max_pages=num("max_pages", 10, 1, 50, int))
        sid = mgr.start(opts)
        return jsonify({"id": sid}), 201

    @app.get("/api/scans/<sid>")
    def get_scan(sid):
        doc = dict(get_rec(sid).doc)
        doc["counts"] = counts(doc["findings"])
        since = request.args.get("log_since", type=int)
        if since is not None:
            doc["log_offset"] = since
            doc["log"] = doc["log"][since:]
        return jsonify(doc)

    @app.post("/api/scans/<sid>/cancel")
    def cancel_scan(sid):
        require_json()
        get_rec(sid)
        return jsonify({"cancelled": mgr.cancel(sid)})

    @app.delete("/api/scans/<sid>")
    def delete_scan(sid):
        require_json()
        get_rec(sid)
        mgr.delete(sid)
        return jsonify({"deleted": True})

    @app.post("/api/scans/<sid>/manual/<mid>")
    def update_manual(sid, mid):
        require_json()
        rec = get_rec(sid)
        body = request.get_json(silent=True) or {}
        for m in rec.doc.get("manual", []):
            if m["id"] == mid:
                if "status" in body:
                    if body["status"] not in MANUAL_STATES:
                        return jsonify({"error": "invalid status"}), 400
                    m["status"] = body["status"]
                if "notes" in body:
                    m["notes"] = str(body["notes"])[:10000]
                mgr.save(sid, force=True)
                return jsonify(m)
        abort(404)

    @app.get("/api/scans/<sid>/report.<fmt>")
    def report(sid, fmt):
        doc = get_rec(sid).doc
        makers = {"json": (to_json, "application/json"), "html": (to_html, "text/html"),
                  "md": (to_markdown, "text/markdown")}
        if fmt not in makers:
            abort(404)
        fn, mime = makers[fmt]
        host = re.sub(r"[^A-Za-z0-9.-]+", "_", re.sub(r"^https?://", "", doc["target"]))[:60]
        return Response(fn(doc), mimetype=mime, headers={
            "Content-Disposition": f'attachment; filename="iis-scan-{host}-{sid}.{fmt}"'})

    return app


def run_server(host: str, port: int, data_dir: str):
    app = create_app(data_dir)
    try:
        from gunicorn.app.base import BaseApplication
    except ImportError:
        print(f"IIS Scanner web UI on http://{host}:{port}/ (Flask development server)")
        app.run(host=host, port=port, threaded=True)
        return

    class App(BaseApplication):
        def load_config(self):
            # One worker: running scans live in this process.
            self.cfg.set("bind", f"{host}:{port}")
            self.cfg.set("workers", 1)
            self.cfg.set("threads", 16)
            self.cfg.set("timeout", 120)
            self.cfg.set("accesslog", "-")

        def load(self):
            return app

    print(f"IIS Scanner web UI on http://{host}:{port}/")
    App().run()
