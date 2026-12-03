"""Command line interface.

  iis-scanner <url> [options]     run a scan in the terminal
  iis-scanner web [options]       start the optional web UI
"""

import argparse
import os
import sys
import threading
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.prompt import Prompt

from . import __version__, tools
from .report import ScanRecord, TerminalReporter, scan_id, to_html, to_json, to_markdown
from .scanner import CHECK_ORDER, CHECKS, ScanOptions, Scanner

console = Console(highlight=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="iis-scanner",
        description="IIS / ASP.NET vulnerability scanner. Automates the checks from the HackTricks IIS "
                    "guide and lists the manual follow-ups. Run 'iis-scanner web' for the web UI.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  iis-scanner https://target.example.com
  iis-scanner https://target.example.com --html report.html --json report.json
  iis-scanner http://10.0.0.5 --proxy http://127.0.0.1:8080 --timeout 20
  iis-scanner https://target.example.com -H 'Cookie: ASP.NET_SessionId=...' --interactive
  iis-scanner https://target.example.com --checks tilde,internal-ip,ms15-034
  iis-scanner https://target.example.com --wordlist /opt/wordlists/seclists-IIS.txt --threads 20
  iis-scanner web --host 127.0.0.1 --port 5070
""")
    p.add_argument("url", nargs="?", help="target URL, e.g. https://target.com or https://target.com/app/")
    g = p.add_argument_group("connection")
    g.add_argument("--verify-ssl", action="store_true", help="verify TLS certificates (default: off)")
    g.add_argument("--timeout", type=float, default=10, metavar="SEC", help="per-request timeout (default 10)")
    g.add_argument("--proxy", metavar="URL", help="HTTP proxy, e.g. http://127.0.0.1:8080 (raw-socket checks bypass it)")
    g.add_argument("--user-agent", metavar="UA", help="custom User-Agent")
    g.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                   help="extra request header (repeatable), e.g. for an auth cookie")
    g.add_argument("--threads", type=int, default=10, help="concurrent requests for path probes (default 10)")
    g.add_argument("--delay", type=float, default=0.0, metavar="SEC", help="delay before each request")
    g = p.add_argument_group("checks")
    g.add_argument("--list-checks", action="store_true", help="list check ids and exit")
    g.add_argument("--checks", metavar="IDS", help="comma-separated check ids to run (default: all)")
    g.add_argument("--skip", metavar="IDS", help="comma-separated check ids to skip")
    g.add_argument("--intrusive", action="store_true",
                   help="allow the PUT/MOVE upload test (writes and deletes a harmless .txt file)")
    g.add_argument("--no-shortscan", action="store_true", help="do not run shortscan (native tilde detection still runs)")
    g.add_argument("--shortscan-path", metavar="PATH", help="path to the shortscan binary")
    g.add_argument("--shortscan-timeout", type=int, default=900, metavar="SEC", help="max shortscan runtime (default 900)")
    g.add_argument("--wordlist", metavar="FILE", help="content discovery wordlist (default: built-in IIS list)")
    g.add_argument("--no-discovery", action="store_true", help="skip content discovery")
    g.add_argument("--max-pages", type=int, default=10, help="max ASPX pages checked for ViewState/keys")
    g = p.add_argument_group("output")
    g.add_argument("--json", metavar="FILE", help="write a JSON report")
    g.add_argument("--html", metavar="FILE", help="write an HTML report")
    g.add_argument("--md", metavar="FILE", help="write a Markdown report")
    g.add_argument("-v", "--verbose", action="store_true", help="print all evidence lines")
    g.add_argument("--hide-pass", action="store_true", help="do not print passed checks")
    g.add_argument("--interactive", action="store_true",
                   help="after the scan, walk through each manual check and record the result")
    g.add_argument("--manual-detail", action="store_true", help="print every manual check in full")
    g.add_argument("--no-manual", action="store_true", help="do not print the manual checklist")
    p.add_argument("--version", action="version", version=f"iis-scanner {__version__}")
    return p


def build_web_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iis-scanner web", description="Start the IIS Scanner web UI.")
    p.add_argument("--host", default=os.environ.get("IISSCAN_HOST", "127.0.0.1"),
                   help="bind address (default 127.0.0.1; the UI has no login, keep it private)")
    p.add_argument("--port", type=int, default=int(os.environ.get("IISSCAN_PORT", "5070")))
    p.add_argument("--data", default=os.environ.get("IISSCAN_DATA", "data"), help="directory for saved scans")
    return p


def parse_headers(items):
    out = {}
    for h in items or []:
        if ":" not in h:
            raise SystemExit(f"invalid header (expected 'Name: value'): {h}")
        k, v = h.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def list_checks():
    for cid in CHECK_ORDER:
        title, _, intrusive = CHECKS[cid]
        console.print(f"  [bold]{cid:<18}[/bold] {escape(title)}" + ("  [yellow](intrusive)[/yellow]" if intrusive else ""))


def interactive_manual(rep: TerminalReporter, manual):
    choices = {"d": "done", "v": "vulnerable", "n": "n/a", "s": "pending"}
    console.print()
    console.rule("[bold white]Manual checks: interactive[/bold white]")
    console.print("[dim]For each check: [d]one (nothing found), [v]ulnerable, [n]ot applicable, "
                  "[s]kip for now, [q]uit. Results go into the report.[/dim]")
    for i, m in enumerate(manual, 1):
        console.print()
        mark = "[bold red]PRIORITY[/bold red] " if m["priority"] else ""
        console.print(f"[bold]{i}/{len(manual)} {mark}{escape(m['title'])}[/bold]")
        rep.print_manual_detail(m)
        ans = Prompt.ask("  Result", choices=["d", "v", "n", "s", "q"], default="s")
        if ans == "q":
            break
        m["status"] = choices[ans]
        if ans in ("d", "v"):
            m["notes"] = Prompt.ask("  Notes (optional)", default="")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "web":
        wa = build_web_parser().parse_args(argv[1:])
        from .web.app import run_server
        run_server(wa.host, wa.port, wa.data)
        return 0

    args = build_parser().parse_args(argv)
    if args.list_checks:
        list_checks()
        return 0
    if not args.url:
        build_parser().print_usage()
        console.print("error: a target URL is required (or use 'iis-scanner web' for the web UI)")
        return 2

    def ids(s):
        out = [x.strip() for x in (s or "").split(",") if x.strip()]
        bad = [x for x in out if x not in CHECKS]
        if bad:
            raise SystemExit(f"unknown check id(s): {', '.join(bad)} (see --list-checks)")
        return out

    shortscan_path = None
    if not args.no_shortscan:
        shortscan_path = args.shortscan_path or tools.find_shortscan()
        if shortscan_path:
            console.print(f"[green]✔[/green] shortscan: [dim]{escape(shortscan_path)}[/dim]")
        else:
            console.print("[yellow]⚠ shortscan not found[/yellow] [dim](tilde names will not be enumerated; "
                          "go install github.com/bitquark/shortscan/cmd/shortscan@v0.9.2 or use Docker)[/dim]")
    if tools.badsecrets_available():
        console.print("[green]✔[/green] badsecrets: [dim]available[/dim]")
    else:
        console.print("[yellow]⚠ badsecrets not installed[/yellow] [dim](known machine-key checks skipped; pip install badsecrets)[/dim]")

    opts = ScanOptions(
        url=args.url, timeout=args.timeout, verify_ssl=args.verify_ssl, proxy=args.proxy,
        user_agent=args.user_agent, headers=parse_headers(args.header), threads=max(1, args.threads),
        delay=args.delay, checks=ids(args.checks) or None, skip=ids(args.skip), intrusive=args.intrusive,
        shortscan=not args.no_shortscan, shortscan_path=shortscan_path,
        shortscan_timeout=args.shortscan_timeout, wordlist=args.wordlist,
        discovery=not args.no_discovery, max_pages=args.max_pages)

    rep = TerminalReporter(console, verbose=args.verbose, show_pass=not args.hide_pass)
    record = ScanRecord(scan_id(), args.url, opts.to_dict())

    def emit(ev, payload):
        record(ev, payload)
        rep(ev, payload)

    cancel = threading.Event()
    scanner = Scanner(opts, emit=emit, cancel=cancel)
    result = {}
    t = threading.Thread(target=lambda: result.update(scanner.run()), daemon=True)
    t.start()
    try:
        while t.is_alive():
            t.join(0.3)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted, stopping (press Ctrl+C again to force)...[/yellow]")
        cancel.set()
        try:
            t.join()
        except KeyboardInterrupt:
            return 130

    manual = record.doc["manual"]
    if manual and not args.no_manual:
        rep.print_manual(manual, full=args.manual_detail)
        if args.interactive:
            if sys.stdin.isatty():
                try:
                    interactive_manual(rep, manual)
                except (KeyboardInterrupt, EOFError):
                    console.print("\n[dim]Interactive review stopped.[/dim]")
            else:
                console.print("[yellow]--interactive needs a terminal (with Docker use 'docker compose run', "
                              "which allocates one).[/yellow]")

    for path, fn in ((args.json, to_json), (args.html, to_html), (args.md, to_markdown)):
        if path:
            Path(path).write_text(fn(record.doc), encoding="utf-8")
            console.print(f"[green]Report written:[/green] {escape(path)}")
    if result.get("error"):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
