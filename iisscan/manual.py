"""Manual follow-up checks from the HackTricks IIS guide that cannot be safely
or reliably automated. The scanner marks a check as a priority when a finding
carries one of its trigger tags, and adds context (for example the shortnames
that were found) so the tester knows where to start.

{target} in commands is replaced with the scanned URL.
"""

import copy
from typing import List
from urllib.parse import urlparse

from .models import Finding, ManualCheck

HT = "https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/iis-internet-information-services.html"

MANUAL_CHECKS = [
    ManualCheck(
        id="vhost-bruteforce",
        title="Virtual host discovery",
        why="An HTTPAPI 2.0 404 means IIS did not recognise the Host header. The real sites are bound to hostnames you need to find.",
        steps=[
            "Collect names from the TLS certificate (see the TLS finding), DNS and passive sources.",
            "Brute-force Host headers against the IP and compare responses.",
        ],
        commands=["ffuf -u {target}/ -H 'Host: FUZZ.example.com' -w vhosts.txt -fs 0"],
        references=[HT],
        triggers=["httpapi-404", "tls-names"],
    ),
    ManualCheck(
        id="shortname-completion",
        title="Complete tilde (8.3) shortnames to full names",
        why="Shortnames only reveal the first 6 characters of a name and 3 of the extension. Full names usually expose backups, configs or admin pages.",
        steps=[
            "For each partial name, fuzz the missing part with separators (-, _, %20 or nothing).",
            "Search GitHub / BigQuery for real file names that start with the prefix.",
            "Try LLM-assisted completion (Invicti brainstorm fuzzer_shortname.py).",
        ],
        commands=[
            "ffuf -w wordlist.txt -u {target}/PREFIXFUZZ.EXT -mc 200,301,302,403",
            "ffuf -w wordlist.txt -u {target}/PREFIX-FUZZ.EXT -mc 200,301,302,403",
            "ffuf -w wordlist.txt -u {target}/PREFIX_FUZZ.EXT -mc 200,301,302,403",
            "ffuf -w wordlist.txt -u {target}/PREFIX%20FUZZ.EXT -mc 200,301,302,403",
            "SELECT DISTINCT path FROM `bigquery-public-data.github_repos.files` WHERE REGEXP_CONTAINS(path, r'(?i)(\\/prefix[a-z0-9]+\\.ext|^prefix[a-z0-9]+\\.ext)') LIMIT 1000",
            "java -jar iis_shortname_scanner.jar 2 20 {target}/",
        ],
        references=[HT, "https://github.com/irsdl/IIS-ShortName-Scanner",
                    "https://github.com/Invicti-Security/brainstorm"],
        triggers=["tilde"],
    ),
    ManualCheck(
        id="content-discovery",
        title="Full content discovery with IIS wordlists",
        why="The built-in list is short. HackTricks recommends large IIS/ASP.NET lists and the extension set below.",
        steps=[
            "Run a full wordlist (SecLists Web-Servers/IIS.txt, SVNDigger aspx/asp, HackTricks iisfinal.txt). The Docker image ships the SecLists IIS lists in /opt/wordlists.",
            "Lower-case and de-duplicate custom lists, IIS is case-insensitive.",
            "Re-run this scanner with --wordlist to feed results into the bypass and listing checks.",
        ],
        commands=[
            "ffuf -u {target}/FUZZ -w iis-wordlist.txt -e .asp,.aspx,.ashx,.asmx,.config,.json,.xml,.zip,.bak,.txt -mc 200,301,302,403 -fs 0",
            "iis-scanner {target} --wordlist /opt/wordlists/seclists-IIS.txt",
        ],
        references=[HT, "https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content/Web-Servers"],
        triggers=["discovery"],
    ),
    ManualCheck(
        id="path-traversal",
        title="Path traversal / file download to web.config and DLLs",
        why="Download handlers (file=, id=, path=) on IIS often allow ..%2f traversal to web.config, Views/web.config and /bin/*.dll, which are then decompiled.",
        steps=[
            "Find parameters that return files (download, export, image, attachment handlers).",
            "Request ..%2f..%2fweb.config, then Views/web.config and per-area web.config files.",
            "Read assembly names from web.config and pull bin/<Assembly>.dll, then decompile with dnSpy, ILSpy or dotPeek.",
            "Try the Windows file list shipped with this tool (iisscan/wordlists/windows_files.txt).",
        ],
        commands=[
            "GET /download?file=..%2f..%2fweb.config",
            "GET /download?file=..%2f..%2fViews/web.config",
            "GET /download?file=..%2f..%2fbin/WebApplication1.dll",
        ],
        references=[HT],
        triggers=["bin-dll", "cookieless"],
    ),
    ManualCheck(
        id="dll-review",
        title="Decompile downloaded assemblies",
        why="Application DLLs contain connection strings, keys, hidden endpoints and vulnerable code paths.",
        steps=["Open each recovered DLL in dnSpy / ILSpy / dotPeek and review controllers, handlers and config usage."],
        references=[HT],
        triggers=["bin-dll"],
    ),
    ManualCheck(
        id="upload-abuse",
        title="File upload abuse (web.config, extension quirks)",
        why="If an upload feature exists, IIS-specific extensions and a crafted web.config can lead to XSS or code execution.",
        steps=[
            "Try uploading web.config with an ASP payload inside a comment.",
            "If .asp/.aspx are blocked try: .cer .hxt .htm (HTML), .dtd .mno .vml .xsl .xht .svg .xml .xsd .xsf .svgz .xslt .wsdl .xhtml (XML/XSS), .stm .shtm .shtml (SSI).",
            "Try trailing dots: shell.aspx. shell.aspx.. shell.aspx...",
            "If a file-write exists in an MVC app, write a Razor view (~/Views/<Controller>/<Action>.cshtml) and request the route.",
        ],
        references=[HT, "https://soroush.secproject.com/blog/2014/07/upload-a-web-config-file-for-fun-profit/",
                    "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Upload%20Insecure%20Files/Configuration%20IIS%20web.config"],
        triggers=["webdav-put", "webdav"],
    ),
    ManualCheck(
        id="webdav-exploitation",
        title="WebDAV exploitation",
        why="WebDAV is enabled. Writable folders and MOVE/COPY tricks can lead to code execution.",
        steps=[
            "Test every discovered folder for write access (davtest), not only the root.",
            "Upload as .txt then MOVE/COPY to .asp, .aspx or 'shell.asp;.txt'.",
            "On IIS 6.0 verify CVE-2017-7269 (ScStoragePathFromUrl) only with authorisation, the exploit is a buffer overflow.",
        ],
        commands=["davtest -url {target}/", "cadaver {target}/"],
        references=[HT],
        triggers=["webdav", "webdav-put", "cve-2017-7269"],
    ),
    ManualCheck(
        id="ntfs-auth-bypass",
        title="Verify NTFS stream / path confusion bypasses",
        why="Protected folders were found. Confirm any automated bypass and try it on deeper paths and files.",
        steps=[
            "Try /admin:$i30:$INDEX_ALLOCATION/admin.aspx and /admin::$INDEX_ALLOCATION/admin.aspx on each protected folder.",
            "Combine with tilde results to find files inside protected folders.",
            "Behind a reverse proxy, try /anything/..%2fadmin/ (proxy sees /anything/, IIS decodes %2f).",
        ],
        references=[HT],
        triggers=["protected-dirs", "auth-bypass"],
    ),
    ManualCheck(
        id="cve-2022-30209",
        title="IIS auth cache hash collision (CVE-2022-30209)",
        why="IIS caches Basic auth credentials by a weak hash. Colliding passwords can authenticate as another cached user.",
        steps=[
            "Only relevant where Basic auth protects content and IIS is unpatched (before July 2022).",
            "Generate a password whose HashString collides with a valid user's password and test while the real login is cached.",
        ],
        commands=["curl -I -su 'user:ZeeiJT' '{target}/protected/'"],
        references=[HT, "https://blog.orange.tw/2022/08/lets-dance-in-the-cache-destabilizing-hash-table-on-microsoft-iis.html"],
        triggers=["basic-auth"],
    ),
    ManualCheck(
        id="machinekey-abuse",
        title="MachineKey / ViewState / forms auth abuse",
        why="With a known or leaked machineKey, ViewState deserialisation gives RCE and .ASPXAUTH tickets can be forged.",
        steps=[
            "Run badsecrets against every ASPX page and cookie (the scanner does this for pages it finds).",
            "If a key is known, build a ViewState payload with ysoserial.net and the page path/apppath.",
            "Check forms auth: protection=\"All\", role data in UserData, and key reuse across nodes.",
            "Reuse of default keys across sites: an .ASPXAUTH cookie from another site with the same keys may be accepted.",
        ],
        commands=[
            "badsecrets --url {target}/login.aspx",
            "ysoserial.exe -p ViewState -g TextFormattingRunProperties -c \"whoami\" --path=\"/app/login.aspx\" --apppath=\"/\" --validationalg=\"SHA1\" --validationkey=\"<KEY>\" --decryptionalg=\"AES\" --decryptionkey=\"<KEY>\"",
        ],
        references=[HT, "https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/"],
        triggers=["viewstate", "machinekey", "aspxauth"],
    ),
    ManualCheck(
        id="telerik",
        title="Telerik UI exploitation",
        why="Telerik handlers were found. Several versions have pre-auth RCE (CVE-2019-18935, CVE-2017-9248, CVE-2025-3600).",
        steps=[
            "Identify the exact Telerik version (page source, DLL version, handler responses).",
            "CVE-2025-3600: WebResource.axd image editor cache (type=iec). Causes DoS on test, agree scope first.",
            "Use known-key checks (badsecrets Telerik modules) and RAU_crypto / dp_crypto for older versions.",
        ],
        references=[HT, "https://github.com/noperator/CVE-2019-18935"],
        triggers=["telerik"],
    ),
    ManualCheck(
        id="param-pollution",
        title="HTTP parameter pollution / WAF bypass",
        why="ASP.NET joins duplicate parameters with commas, which can split a payload across parameters a WAF inspects separately.",
        steps=["For a reflected parameter, send ?p=<svg/&p=onload=alert(1)> and check the joined value."],
        references=[HT],
        triggers=[],
    ),
    ManualCheck(
        id="http2-tunnelling",
        title="HTTP/2 downgrade request tunnelling",
        why="Front-ends that downgrade HTTP/2 to HTTP/1.1 for IIS may forward malformed Transfer-Encoding headers.",
        steps=[
            "Send 'Transfer-Encoding : chunked' (space before colon) over HTTP/2 with a correct Content-Length and a nested request in the body.",
            "Look for a nested HTTP/1.1 status line in the response body. Repeat, results are sporadic.",
        ],
        references=[HT, "https://github.com/t0xodile/the-single-packet-shovel"],
        triggers=["http2"],
    ),
    ManualCheck(
        id="httpsys-cve-2026-47291",
        title="HTTP.sys header fragmentation (CVE-2026-47291)",
        why="RCE in HTTP.sys over HTTPS when MaxRequestBytes is raised. Not safely testable remotely.",
        steps=[
            "Confirm the July 2026 Windows update is installed.",
            "On the host, check HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\MaxRequestBytes (>= 262144 is exposed, <= 65535 is the documented mitigation).",
        ],
        references=["https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-47291"],
        triggers=["iis"],
    ),
    ManualCheck(
        id="post-exploitation",
        title="Post-access IIS review (credentials, configs, modules)",
        why="With a shell or file read on the host, IIS stores credentials and keys in predictable places.",
        steps=[
            "Check webroot write access: icacls C:\\inetpub\\wwwroot.",
            "Dump app pool and vdir credentials with appcmd, review C:\\inetpub\\history config snapshots.",
            "Decrypt protected config sections with aspnet_regiis, collect Data Protection key rings.",
            "Enumerate global modules and handlers for backdoors (also unknown DLLs in bin and the GAC).",
        ],
        commands=[
            "%windir%\\system32\\inetsrv\\appcmd.exe list apppool /text:*",
            "%windir%\\system32\\inetsrv\\appcmd.exe list vdir /text:*",
            "%windir%\\system32\\inetsrv\\appcmd.exe list config /section:system.webServer/globalModules",
            "aspnet_regiis.exe -pdf \"connectionStrings\" \"C:\\inetpub\\wwwroot\\MyApplication\"",
            "dir /s /b C:\\inetpub\\history\\applicationHost.config",
        ],
        references=[HT],
        triggers=[],
    ),
    ManualCheck(
        id="persistence-hunting",
        title="Fileless / module persistence hunting (defensive)",
        why="Known IIS implants live in w3wp.exe as managed modules or VirtualPathProviders.",
        steps=[
            "Look for odd .aspx files with long Base64/Gzip blobs, cookie-heavy POSTs, unbacked modules in w3wp.exe.",
            "Check for unexpected native/managed modules and VirtualPathProvider registrations.",
        ],
        references=[HT, "https://unit42.paloaltonetworks.com/phantom-taurus/"],
        triggers=[],
    ),
    ManualCheck(
        id="passive-discovery",
        title="Passive discovery of related IIS hosts",
        why="Other IIS hosts in the same organisation are often less hardened.",
        steps=["Run search engine and Shodan dorks, then scan the results with this tool (or httpx -td)."],
        commands=[
            "ssl:\"example.com\" http.title:\"IIS\"",
            "site:example.com inurl:aspnet_client",
            "site:example.com inurl:_vti_bin",
            "site:example.com ext:aspx | ext:ashx | ext:asmx",
            "httpx -l targets.txt -td | grep IIS",
        ],
        references=[HT],
        triggers=[],
    ),
    ManualCheck(
        id="exchange",
        title="Exchange-specific testing",
        why="Exchange endpoints were detected. Exchange has its own critical bug classes (ProxyLogon, ProxyShell, ProxyNotShell).",
        steps=["Identify the exact build from X-OWA-Version or /owa/auth/ paths and compare with Microsoft's build list.",
               "Test NTLM-enabled endpoints for password spraying only within scope."],
        references=["https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates"],
        triggers=["exchange"],
    ),
]


def build_manual_checks(findings: List[Finding], target: str) -> List[ManualCheck]:
    """Return a fresh, per-scan copy of the manual checklist, with priority and
    context derived from the automated findings."""
    tags = {}
    for f in findings:
        if f.status in ("VULNERABLE", "INFO"):
            for t in f.tags:
                tags.setdefault(t, []).append(f)

    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    out = []
    for mc in MANUAL_CHECKS:
        c = copy.deepcopy(mc)
        c.commands = [cmd.replace("{target}", base) for cmd in c.commands]
        hits = [f for t in c.triggers for f in tags.get(t, [])]
        if hits:
            c.priority = True
            seen = set()
            for f in hits:
                if f.name in seen:
                    continue
                seen.add(f.name)
                c.context.append(f"{f.name}: {f.detail}")
                for ev in f.evidence[:8]:
                    c.context.append(f"  {ev}")
        out.append(c)
    out.sort(key=lambda c: not c.priority)
    return out
