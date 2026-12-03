# Changelog

## 2.0.1 (2026-12-03)

### Changed
- Docker Compose stores web UI scans in a named volume (`scan-data`) instead of the `./data` bind mount. On a fresh
  checkout Docker created `./data` owned by root, the container (uid 1000) couldn't create `/data/scans`, and it kept
  restarting. The volume takes its owner from the image, so no `mkdir`/`chown` is needed. Existing scans in `./data`
  are not moved automatically; see the README.

## 2.0.0 (2026-12-02)

Rewrite as the `iisscan` package. `python3 iis_scanner.py <url>` still works.

### Fixed
- Tilde check reported every target as vulnerable: shortscan prints "Vulnerable: No", which matched the
  `"vulnerable" in output` test, and the shortname regex matched unrelated text. shortscan now runs with JSON output
  and its verdict and results are parsed directly.
- Internal IP check sent a spoofed Host instead of the HTTP/1.0 request without Host that triggers the leak, and
  flagged the target's own private IP. Raw HTTPS requests were sent without TLS.
- Sensitive files were reported on any 200 or 403 (catch-all sites produced many false positives). Files are now
  confirmed by content signatures and a soft-404 baseline.
- DEBUG verb check flagged any unexpected status; it now requires the `200 OK` ASP.NET debug response.
- "ASP.NET 4.0.30319 is a known-vulnerable runtime" was wrong (that string covers every .NET 4.x).
- Cookie flags are read from the raw Set-Cookie headers, including redirects.
- Output from external tools no longer breaks the terminal (rich markup is escaped).

### Added
- Checks from the HackTricks IIS guide: HTTPAPI 2.0 404 / host-bound sites, TLS certificate names, handler mapping per
  extension, NTLM info leak, content discovery with soft-404 detection, extended sensitive file list (web.config
  backups, Views/web.config, connectionstrings.config, appsettings*.json, secrets.json, WS_FTP.LOG, _vti_pvt files,
  ...), /bin DLL download including the cookieless `(S(X))` trick, `$INDEX_ALLOCATION` and `..%2f` auth bypasses,
  ViewState and known machine keys (badsecrets), Telerik handlers, MS15-034, WebDAV / CVE-2017-7269, optional PUT/MOVE
  upload test, legacy TLS, HTTP/2, end-of-life IIS versions, X-SourceFiles leak.
- Built-in tilde detection that works without shortscan.
- Manual checklist for everything that cannot be automated, prioritised by findings, with `--interactive` recording.
- JSON, HTML and Markdown reports.
- Optional Flask web UI with background scans, live progress, manual checklist tracking and exports.
- Dockerfile and docker-compose (shortscan, badsecrets and SecLists IIS wordlist included).
- Test suite with a mock IIS server.

## 1.0.0

- Initial single-file scanner with 15 checks.
