# IIS Scanner

Scanner for Microsoft IIS and ASP.NET misconfigurations and vulnerabilities. It automates the checks from the
[HackTricks IIS guide](https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/iis-internet-information-services.html)
that can be tested safely over HTTP, then gives you a checklist of the manual follow-ups (prioritised by what the scan found).

- **Terminal first**: live, coloured output in the terminal, with JSON / HTML / Markdown reports.
- **Optional web UI**: start scans, watch progress, work through the manual checklist and export reports from a browser.
- **Third-party tools built in**: [shortscan](https://github.com/bitquark/shortscan) for tilde (8.3) name enumeration and
  [badsecrets](https://github.com/blacklanternsecurity/badsecrets) for known ASP.NET machine keys.
- **Runs locally or in Docker**, your choice.

Only scan systems you are authorised to test.

## Quick start

### Docker (everything included)

```bash
mkdir -p reports                                         # CLI reports (bind mount; the container runs as uid 1000)
docker compose build

# Terminal scan (reports land in ./reports)
docker compose run --rm cli https://target.example.com --html report.html --json report.json

# Web UI on http://127.0.0.1:5070
docker compose up -d web
```

The image contains shortscan (pinned v0.9.2), badsecrets and the SecLists IIS wordlists (`Web-Servers/IIS.txt`, `IIS-systemweb.txt`) in `/opt/wordlists/`.
To scan something running on the Docker host itself, use host networking:
`docker run --rm -it --network host -v ./reports:/reports iis-scanner http://127.0.0.1:8080/`.

### Local

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt            # requests, rich, badsecrets, flask, gunicorn
go install github.com/bitquark/shortscan/cmd/shortscan@v0.9.2   # optional, for tilde enumeration
export PATH=$PATH:$(go env GOPATH)/bin

python3 iis_scanner.py https://target.example.com          # or: python3 -m iisscan ..., or: pip install . && iis-scanner ...
python3 iis_scanner.py web                                  # web UI on http://127.0.0.1:5070
```

Only `requests` and `rich` are required. Without shortscan the built-in tilde detection still runs but names are not enumerated;
without badsecrets the known-key check is skipped; Flask/gunicorn are only needed for the web UI.

## Terminal usage

```
iis-scanner <url> [options]

  --timeout SEC          per-request timeout (default 10)
  --proxy URL            HTTP proxy such as Burp (raw-socket checks bypass it)
  -H 'Name: value'       extra header, repeatable (e.g. an authenticated session cookie)
  --threads N            concurrency for path probes (default 10), --delay SEC to slow down
  --checks a,b / --skip a,b   choose checks (see --list-checks)
  --wordlist FILE        content discovery list (default: built-in IIS list)
  --intrusive            allow the PUT/MOVE upload test (writes, then deletes, a .txt file)
  --no-shortscan         do not run shortscan
  --json/--html/--md F   write reports
  --interactive          walk through each manual check after the scan and record the result in the report
  --manual-detail        print every manual check in full, -v prints all evidence, --hide-pass hides passed checks
```

Ctrl+C stops the scan cleanly; findings so far are still printed and exported.

## What is automated

| Check id | What it does |
|---|---|
| `fingerprint` | Server / X-Powered-By / X-AspNet-Version / Exchange and SharePoint headers, IIS to Windows version mapping, end-of-life detection, X-SourceFiles path leak, `.NET` versions via `aspnet_client` |
| `tls` | Certificate names (for vhost discovery), legacy TLS 1.0/1.1, HTTP/2 (ALPN) |
| `host-header` | HTTPAPI 2.0 404 (site bound to a host name), HTTP.sys banner with an empty Host |
| `https-redirect`, `security-headers`, `cookies` | Transport and browser hardening, session cookie flags |
| `default-page` | IIS welcome page / `iisstart.htm` |
| `verbose-errors` | ASP.NET yellow screen, IIS detailed errors, request validation errors, physical paths |
| `handlers` | How `.aspx .asp .config .php .ashx .asmx .svc .axd .cshtml .soap` are handled (mapped, blocked, PHP) |
| `debug` | `DEBUG` verb with `Command: stop-debug` (compilation debug="true") |
| `methods` | OPTIONS, WebDAV (PROPFIND), TRACE, IIS 6.0 + WebDAV (CVE-2017-7269), optional PUT/MOVE upload test |
| `ms15-034` | HTTP.sys Range header (CVE-2015-1635), non-destructive range |
| `internal-ip` | HTTP/1.0 requests without Host: internal IPs / host names in Location and Content-Location |
| `ntlm` | NTLM challenge decoding: internal host, domain and Windows build |
| `discovery` | Content discovery with soft-404 detection (built-in list or `--wordlist`), finds protected folders |
| `sensitive-files` | web.config and backups, Views/web.config, connectionstrings.config, global.asax, appsettings*.json, secrets.json, WS_FTP.LOG, FrontPage `_vti_pvt`, .git/.svn, backup archives, Blazor manifests and more, each verified by content signature |
| `aspnet-handlers` | trace.axd, elmah.axd, glimpse.axd |
| `telerik` | Telerik UI handlers (RadAsyncUpload, DialogHandler, ...) and version |
| `dir-listing` | Directory browsing on common and discovered folders |
| `bin-dll` | /bin DLL download, directly and through the cookieless `/(S(X))/b/(S(X))in/` trick (names also taken from leaked web.config files) |
| `auth-bypass` | `:$i30:$INDEX_ALLOCATION`, `::$INDEX_ALLOCATION` and `..%2f` bypasses against every protected folder found |
| `machinekey` | ViewState encryption and known machine keys / framework secrets via badsecrets |
| `tilde` | Built-in 8.3 detection plus shortscan enumeration (full and partial names) |

## Manual checks

After every scan the tool lists the HackTricks items that need a human (vhost brute force, completing shortnames,
large wordlists, path traversal to web.config/DLLs, upload abuse, WebDAV exploitation, CVE-2022-30209 hash collisions,
machineKey abuse with ysoserial, Telerik exploitation, parameter pollution, HTTP/2 tunnelling, HTTP.sys CVE-2026-47291,
post-access IIS review and persistence hunting). Items related to findings are marked **priority** and include the
relevant evidence. Track them with `--interactive` in the terminal or on the Manual checks tab in the web UI; status and
notes are included in exports.

## Web UI

`iis-scanner web [--host 127.0.0.1] [--port 5070] [--data DIR]` (or `docker compose up -d web`).

- Scans run in the background (`IISSCAN_MAX_CONCURRENT`, default 2) and are stored as JSON in `data/scans/` (with
  Docker Compose: the `scan-data` named volume, kept across rebuilds and removed only by `docker compose down -v`).
- Upgrading a Docker install from 2.0.0 (scans in `./data`): copy them into the volume once, then `./data` can go.

  ```bash
  docker compose run --rm --no-deps --user root --entrypoint sh -v ./data:/old web \
    -c 'cp -a /old/. /data/ && chown -R 1000:1000 /data'
  ```
- Live progress, findings, log, manual checklist with status and notes, HTML / Markdown / JSON export.
- No login by design: it binds to 127.0.0.1 by default. Expose it only behind an authenticating reverse proxy. It honours
  `X-Forwarded-Prefix`, so it works under a sub-path. Credentials passed as `Cookie` or `Authorization` headers are not
  written to disk.
- Wordlists are picked from a fixed list (built-in plus `*.txt` in `IISSCAN_WORDLIST_DIR`), never from arbitrary paths.

## Development

```bash
pip install -r requirements-dev.txt
pytest                                   # runs the scanner against tests/mock_iis.py (vulnerable, hardened, catch-all)
python3 tests/mock_iis.py 8099 vulnerable   # a fake vulnerable IIS for manual testing
```

To add a check: write a method on `Scanner` in `iisscan/scanner.py`, decorate it with `@check("id", "Title")`, add the id
to `CHECK_ORDER`, and report results with `self.add(...)`. Give findings `tags` so related manual checks
(`iisscan/manual.py`) are marked as priority. New probe paths go in `iisscan/data.py`.

Layout: `iisscan/scanner.py` (checks, no output code), `http.py` (requests, raw sockets, soft-404 baseline),
`tools.py` (shortscan, badsecrets, TLS), `manual.py` (manual checklist), `report.py` (terminal output and exports),
`cli.py`, `web/` (Flask app, templates, static).
