"""Scan recording, terminal output (rich) and report exports (JSON, HTML, Markdown)."""

import html
import json
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .models import SEVERITIES, Finding

BANNER = r"""
  ___ ___ ___   ___
 |_ _|_ _/ __| / __| __ __ _ _ _  _ _  ___ _ _
  | | | |\__ \ \__ \/ _/ _` | ' \| ' \/ -_) '_|
 |___|___|___/ |___/\__\__,_|_||_|_||_\___|_|
"""

SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold cyan",
    "INFO": "bold blue",
    "PASS": "bold green",
}
STATUS_ICON = {"VULNERABLE": "✘", "PASS": "✔", "INFO": "ℹ", "ERROR": "⚠"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ScanRecord:
    """Collects scanner events into a JSON-serialisable document. Shared by the
    CLI and the web UI so both produce identical reports."""

    def __init__(self, scan_id: str, target: str, options: dict):
        self.doc = {
            "id": scan_id, "target": target, "version": __version__, "options": options,
            "status": "queued", "created": now_iso(), "started": None, "finished": None,
            "current": None, "checks": [], "findings": [], "log": [], "manual": [],
            "requests": 0, "duration": None, "error": None,
        }

    def __call__(self, event: str, payload):
        d = self.doc
        if event == "start":
            d["status"] = "running"
            d["started"] = now_iso()
            d["target"] = payload["target"]
            d["checks"] = payload["checks"]
        elif event == "section":
            d["current"] = payload["id"]
        elif event == "finding":
            d["findings"].append(payload.to_dict())
        elif event == "log":
            d["log"].append({"t": now_iso(), "msg": str(payload)})
            if len(d["log"]) > 2000:
                del d["log"][:500]
        elif event == "done":
            d["status"] = payload["status"]
            d["error"] = payload.get("error")
            d["requests"] = payload["requests"]
            d["duration"] = payload["duration"]
            d["manual"] = payload["manual"]
            d["finished"] = now_iso()
            d["current"] = None


def counts(findings: List[dict]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f["status"] == "VULNERABLE":
            c[f["severity"]] = c.get(f["severity"], 0) + 1
        elif f["status"] == "PASS":
            c["PASS"] += 1
        elif f["status"] == "INFO":
            c["INFO"] += 1
    return c


def sorted_issues(findings: List[dict]) -> List[dict]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted([f for f in findings if f["status"] == "VULNERABLE"], key=lambda f: order.get(f["severity"], 9))


# ── terminal ──────────────────────────────────────────────────────────────────

class TerminalReporter:
    def __init__(self, console: Optional[Console] = None, verbose: bool = False, show_pass: bool = True):
        self.c = console or Console(highlight=False)
        self.verbose = verbose
        self.show_pass = show_pass
        self.findings: List[Finding] = []
        self.n = 0

    def __call__(self, event: str, payload):
        c = self.c
        if event == "start":
            c.print(Panel(
                f"[bold cyan]{escape(BANNER)}[/bold cyan]\n"
                f"[dim]Target :[/dim] [bold]{escape(payload['target'])}[/bold]\n"
                f"[dim]Checks :[/dim] {len(payload['checks'])}",
                title=f"[bold white]IIS Scanner v{__version__}[/bold white]", border_style="cyan"))
        elif event == "section":
            self.n += 1
            c.print()
            c.rule(f"[bold white]{self.n}. {escape(payload['title'])}[/bold white]", style="dim white")
        elif event == "finding":
            self.findings.append(payload)
            self.print_finding(payload)
        elif event == "log":
            c.print(f"  [dim]{escape(str(payload))}[/dim]")
        elif event == "done":
            self.print_summary(payload)

    def print_finding(self, f: Finding):
        if f.status == "PASS" and not self.show_pass:
            return
        style = SEV_STYLE.get(f.severity, "white")
        icon = STATUS_ICON.get(f.status, "?")
        colour = {"VULNERABLE": "red", "PASS": "green", "ERROR": "yellow"}.get(f.status, "blue")
        self.c.print(f"  [{colour}]{icon}[/{colour}] [{style}][{f.severity}][/{style}] "
                     f"[bold]{escape(f.name)}[/bold]: {escape(f.detail)}")
        limit = None if self.verbose else 15
        ev = f.evidence if limit is None else f.evidence[:limit]
        for e in ev:
            self.c.print(f"      [dim]{escape(e)}[/dim]")
        if limit is not None and len(f.evidence) > limit:
            self.c.print(f"      [dim]... {len(f.evidence) - limit} more (use -v or a report export)[/dim]")
        if f.recommendation and f.status == "VULNERABLE":
            self.c.print(f"      [italic yellow]↳ {escape(f.recommendation)}[/italic yellow]")

    def print_summary(self, summary: dict):
        c = self.c
        findings = [f.to_dict() for f in self.findings]
        cnt = counts(findings)
        c.print()
        c.rule("[bold white]Scan summary[/bold white]", style="dim white")
        status = summary["status"]
        if status != "done" or summary.get("error"):
            c.print(f"[bold yellow]Scan {escape(status)}[/bold yellow]"
                    + (f": {escape(summary['error'])}" if summary.get("error") else ""))
        t = Table(box=box.ROUNDED, header_style="bold white")
        for s in SEVERITIES:
            t.add_column(f"[{SEV_STYLE[s]}]{s}[/{SEV_STYLE[s]}]", justify="center")
        t.add_row(*[str(cnt[s]) for s in SEVERITIES])
        c.print(t)
        c.print(f"[dim]{summary['requests']} requests in {summary['duration']}s[/dim]")
        issues = sorted_issues(findings)
        if issues:
            t2 = Table(box=box.SIMPLE, header_style="bold white", title="[bold red]Issues[/bold red]")
            t2.add_column("Severity", width=10)
            t2.add_column("Finding", style="bold", min_width=28)
            t2.add_column("Detail", min_width=40)
            for f in issues:
                st = SEV_STYLE.get(f["severity"], "white")
                t2.add_row(f"[{st}]{f['severity']}[/{st}]", escape(f["name"]), escape(f["detail"]))
            c.print(t2)

    def print_manual(self, manual: List[dict], full: bool = False):
        c = self.c
        c.print()
        c.rule("[bold white]Manual checks[/bold white]", style="dim white")
        c.print("[dim]These items from the HackTricks IIS guide cannot be safely automated. "
                "Priority items are relevant to what this scan found.[/dim]\n")
        for i, m in enumerate(manual, 1):
            mark = "[bold red]PRIORITY[/bold red] " if m["priority"] else ""
            c.print(f"[bold]{i:>2}. {mark}{escape(m['title'])}[/bold]  [dim]({m['id']})[/dim]")
            if m["priority"] or full:
                self.print_manual_detail(m)
        if not full:
            c.print("\n[dim]Run with --interactive to walk through each check and record results, "
                    "or --manual-detail to print every item in full.[/dim]")

    def print_manual_detail(self, m: dict):
        c = self.c
        c.print(f"    [italic]{escape(m['why'])}[/italic]")
        for ctx in m.get("context", [])[:12]:
            c.print(f"    [yellow]{escape(ctx)}[/yellow]")
        for s in m["steps"]:
            c.print(f"    • {escape(s)}")
        for cmd in m.get("commands", []):
            c.print(f"      [cyan]$ {escape(cmd)}[/cyan]")
        for r in m.get("references", []):
            c.print(f"      [dim]{escape(r)}[/dim]")


# ── exports ───────────────────────────────────────────────────────────────────

def to_json(doc: dict) -> str:
    return json.dumps(doc, indent=2, default=str)


def to_markdown(doc: dict) -> str:
    cnt = counts(doc["findings"])
    out = [f"# IIS Scanner report: {doc['target']}", "",
           f"- Scanner version: {doc['version']}",
           f"- Started: {doc.get('started') or '-'}, finished: {doc.get('finished') or '-'}",
           f"- Status: {doc['status']}, requests: {doc.get('requests')}", "",
           "| " + " | ".join(SEVERITIES) + " |", "|" + "---|" * len(SEVERITIES),
           "| " + " | ".join(str(cnt[s]) for s in SEVERITIES) + " |", "", "## Issues", ""]
    issues = sorted_issues(doc["findings"])
    if not issues:
        out.append("No issues found.")
    for f in issues:
        out += [f"### [{f['severity']}] {f['name']}", "", f["detail"], ""]
        if f["evidence"]:
            out += ["```"] + f["evidence"] + ["```", ""]
        if f["recommendation"]:
            out += [f"**Recommendation:** {f['recommendation']}", ""]
        for r in f.get("references", []):
            out.append(f"- {r}")
        out.append("")
    out += ["## Informational and passed checks", ""]
    for f in doc["findings"]:
        if f["status"] != "VULNERABLE":
            out.append(f"- **{f['status']}** {f['name']}: {f['detail']}")
    out += ["", "## Manual checks", ""]
    for m in doc.get("manual", []):
        pr = " (priority)" if m["priority"] else ""
        out += [f"### {m['title']}{pr}", "", f"Status: **{m['status']}**", "", m["why"], ""]
        out += [f"- {s}" for s in m["steps"]]
        if m.get("commands"):
            out += ["", "```"] + m["commands"] + ["```"]
        if m.get("notes"):
            out += ["", f"Notes: {m['notes']}"]
        out.append("")
    return "\n".join(out)


_HTML_CSS = """
:root{--bg:#f7f7f8;--panel:#fff;--text:#1d1d1f;--muted:#6b6b76;--border:#e3e3e8;--code:#f1f1f4;
--crit:#b3132b;--high:#d9480f;--med:#b7791f;--low:#1c7ed6;--info:#5f6b7a;--pass:#2b8a3e}
@media (prefers-color-scheme:dark){:root{--bg:#121215;--panel:#1b1b20;--text:#ececf1;--muted:#9a9aa8;
--border:#2c2c34;--code:#24242b;--crit:#ff6b7f;--high:#ff922b;--med:#fcc419;--low:#4dabf7;--info:#a5b0bd;--pass:#69db7c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1000px;margin:0 auto;padding:24px 16px}h1{font-size:22px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.meta{color:var(--muted);font-size:13px}.counts{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}
.count{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:8px 14px;min-width:90px}
.count b{display:block;font-size:20px}.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;margin:10px 0}
.sev{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;color:#fff;margin-right:8px}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.INFO{background:var(--info)}.PASS{background:var(--pass)}
pre{background:var(--code);padding:10px;border-radius:6px;overflow-x:auto;font-size:12.5px;white-space:pre-wrap;word-break:break-all}
.rec{font-size:14px}.muted{color:var(--muted)}a{color:var(--low)}ul{padding-left:20px}
"""


def to_html(doc: dict) -> str:
    e = html.escape
    cnt = counts(doc["findings"])
    parts = [f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
             f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
             f"<title>IIS Scan Report</title><style>{_HTML_CSS}</style></head><body><main>",
             f"<h1>IIS scan: {e(doc['target'])}</h1>",
             f"<div class=\"meta\">Scanner v{e(doc['version'])} | started {e(str(doc.get('started') or '-'))} | "
             f"finished {e(str(doc.get('finished') or '-'))} | status {e(doc['status'])} | "
             f"{e(str(doc.get('requests')))} requests</div><div class=\"counts\">"]
    for s in SEVERITIES:
        parts.append(f"<div class=\"count\"><span class=\"sev {s}\">{s}</span><b>{cnt[s]}</b></div>")
    parts.append("</div><h2>Issues</h2>")
    issues = sorted_issues(doc["findings"])
    if not issues:
        parts.append("<p class=\"muted\">No issues found.</p>")
    for f in issues:
        parts.append(f"<div class=\"card\"><div><span class=\"sev {e(f['severity'])}\">{e(f['severity'])}</span>"
                     f"<b>{e(f['name'])}</b></div><p>{e(f['detail'])}</p>")
        if f["evidence"]:
            parts.append(f"<pre>{e(chr(10).join(f['evidence']))}</pre>")
        if f["recommendation"]:
            parts.append(f"<p class=\"rec\"><b>Recommendation:</b> {e(f['recommendation'])}</p>")
        for r in f.get("references", []):
            parts.append(f"<div><a href=\"{e(r)}\" rel=\"noopener noreferrer\">{e(r)}</a></div>")
        parts.append("</div>")
    parts.append("<h2>Informational and passed checks</h2>")
    for f in doc["findings"]:
        if f["status"] == "VULNERABLE":
            continue
        sev = "PASS" if f["status"] == "PASS" else "INFO"
        parts.append(f"<div class=\"card\"><span class=\"sev {sev}\">{e(f['status'])}</span><b>{e(f['name'])}</b>: "
                     f"{e(f['detail'])}")
        if f["evidence"]:
            parts.append(f"<pre>{e(chr(10).join(f['evidence']))}</pre>")
        parts.append("</div>")
    parts.append("<h2>Manual checks</h2>")
    for m in doc.get("manual", []):
        pr = " <span class=\"sev HIGH\">PRIORITY</span>" if m["priority"] else ""
        parts.append(f"<div class=\"card\"><b>{e(m['title'])}</b>{pr} <span class=\"muted\">status: "
                     f"{e(m['status'])}</span><p>{e(m['why'])}</p>")
        if m.get("context"):
            parts.append(f"<pre>{e(chr(10).join(m['context']))}</pre>")
        parts.append("<ul>" + "".join(f"<li>{e(s)}</li>" for s in m["steps"]) + "</ul>")
        if m.get("commands"):
            parts.append(f"<pre>{e(chr(10).join(m['commands']))}</pre>")
        if m.get("notes"):
            parts.append(f"<p><b>Notes:</b> {e(m['notes'])}</p>")
        parts.append("</div>")
    parts.append("</main></body></html>")
    return "".join(parts)


def scan_id() -> str:
    import secrets
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
