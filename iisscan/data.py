"""Static data: header lists, probe paths with content signatures, version maps.

Adding a new path probe means adding a row to SENSITIVE_PATHS (with a content
signature where one exists, so soft-404 pages are not reported).
"""

import re
from pathlib import Path

WORDLIST_DIR = Path(__file__).parent / "wordlists"
DEFAULT_DISCOVERY_WORDLIST = WORDLIST_DIR / "iis_discovery.txt"
WINDOWS_FILES_LIST = WORDLIST_DIR / "windows_files.txt"

# RFC1918, loopback, link-local and CGNAT ranges.
PRIVATE_IP_RE = re.compile(
    r"\b("
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
    r")\b"
)

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforce HTTPS (HSTS), for example max-age=31536000; includeSubDomains.",
    "Content-Security-Policy": "Restrict where scripts, styles and frames may load from.",
    "X-Frame-Options": "Prevent clickjacking: DENY or SAMEORIGIN (or CSP frame-ancestors).",
    "X-Content-Type-Options": "Disable MIME sniffing: nosniff.",
    "Referrer-Policy": "Limit referrer leakage, for example strict-origin-when-cross-origin.",
}

# Headers that disclose platform details.
INFO_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
    "X-Generator", "X-Runtime", "X-Version", "X-OWA-Version", "X-FEServer",
    "X-BEServer", "X-CalculatedBETarget", "X-DiagInfo", "MicrosoftSharePointTeamServices",
    "X-SharePointHealthScore", "SPRequestGuid", "X-MS-InvokeApp", "X-Powered-By-Plesk",
    "X-SourceFiles",
]

# IIS version to Windows release. Anything older than 10.0 runs on an OS
# that is out of support (Server 2012/2012 R2 ESU ended October 2026).
IIS_WINDOWS = {
    "5.0": "Windows 2000",
    "5.1": "Windows XP",
    "6.0": "Windows Server 2003 / XP x64",
    "7.0": "Windows Server 2008 / Vista",
    "7.5": "Windows Server 2008 R2 / Windows 7",
    "8.0": "Windows Server 2012 / Windows 8",
    "8.5": "Windows Server 2012 R2 / Windows 8.1",
    "10.0": "Windows Server 2016, 2019, 2022 or 2025 / Windows 10 or 11",
}

ASPNET_CLIENT_VERSIONS = ["4_0_30319", "2_0_50727", "1_1_4322", "1_0_3705"]

# Extensions HackTricks says to test for handler mappings, plus common ASP.NET ones.
HANDLER_EXTENSIONS = ["aspx", "asp", "config", "php", "ashx", "asmx", "svc", "axd", "cshtml", "soap"]

# ── Sensitive paths ───────────────────────────────────────────────────────────
# (path, description, severity if confirmed, signature)
# signature: regex (str, matched case-insensitively against text) or bytes
# (magic prefix of the body) or None (status/baseline comparison only).
SENSITIVE_PATHS = [
    ("web.config", "ASP.NET configuration file", "CRITICAL", r"<configuration"),
    ("web.config.bak", "Backup of web.config", "CRITICAL", r"<configuration"),
    ("web.config.old", "Backup of web.config", "CRITICAL", r"<configuration"),
    ("web.config.txt", "Backup of web.config", "CRITICAL", r"<configuration"),
    ("web.config.orig", "Backup of web.config", "CRITICAL", r"<configuration"),
    ("web.config~", "Editor backup of web.config", "CRITICAL", r"<configuration"),
    ("Web.Debug.config", "Web.config transform", "HIGH", r"<configuration"),
    ("Web.Release.config", "Web.config transform", "HIGH", r"<configuration"),
    ("Views/web.config", "MVC Views web.config", "HIGH", r"<configuration"),
    ("connectionstrings.config", "Connection strings file", "CRITICAL", r"<connectionStrings"),
    ("global.asax", "Application source (Global.asax)", "HIGH", r"<%@\s*Application"),
    ("global.asa", "Classic ASP Global.asa", "HIGH", r"<script|Application_OnStart|Session_OnStart"),
    ("appsettings.json", "ASP.NET Core settings", "CRITICAL", r"\"(ConnectionStrings|Logging|AllowedHosts)\""),
    ("appsettings.Development.json", "ASP.NET Core settings", "CRITICAL", r"\"(ConnectionStrings|Logging|AllowedHosts)\""),
    ("appsettings.Staging.json", "ASP.NET Core settings", "CRITICAL", r"\"(ConnectionStrings|Logging|AllowedHosts)\""),
    ("appsettings.Production.json", "ASP.NET Core settings", "CRITICAL", r"\"(ConnectionStrings|Logging|AllowedHosts)\""),
    ("appsettings.Local.json", "ASP.NET Core settings", "CRITICAL", r"\"(ConnectionStrings|Logging|AllowedHosts)\""),
    ("secrets.json", "User secrets file", "CRITICAL", r"^\s*\{"),
    ("packages.config", "NuGet package list", "LOW", r"<packages"),
    ("WS_FTP.LOG", "WS_FTP transfer log", "MEDIUM", r"\d{4}\.\d{2}\.\d{2}|->"),
    ("_vti_pvt/service.cnf", "FrontPage service config", "MEDIUM", r"vti_"),
    ("_vti_pvt/service.pwd", "FrontPage password file", "CRITICAL", r"#|:"),
    ("_vti_pvt/administrators.pwd", "FrontPage admin password file", "CRITICAL", r"#|:"),
    ("_vti_pvt/authors.pwd", "FrontPage authors password file", "CRITICAL", r"#|:"),
    ("_vti_inf.html", "FrontPage Server Extensions", "LOW", r"FPVersion|vti_"),
    ("_vti_bin/_vti_aut/author.dll", "FrontPage authoring DLL", "HIGH", r"vti_|FrontPage"),
    (".git/HEAD", "Git repository", "CRITICAL", r"^ref: refs/"),
    (".git/config", "Git repository config", "CRITICAL", r"\[core\]"),
    (".svn/entries", "Subversion metadata", "HIGH", r"^\d+\s*$|dir\n"),
    (".svn/wc.db", "Subversion database", "HIGH", b"SQLite format 3"),
    (".DS_Store", "macOS folder metadata", "LOW", b"\x00\x00\x00\x01Bud1"),
    (".env", "Environment file", "CRITICAL", r"^[A-Z_][A-Z0-9_]*\s*="),
    ("backup.zip", "Site backup archive", "CRITICAL", b"PK\x03\x04"),
    ("site.zip", "Site backup archive", "CRITICAL", b"PK\x03\x04"),
    ("www.zip", "Site backup archive", "CRITICAL", b"PK\x03\x04"),
    ("wwwroot.zip", "Site backup archive", "CRITICAL", b"PK\x03\x04"),
    ("web.zip", "Site backup archive", "CRITICAL", b"PK\x03\x04"),
    ("phpinfo.php", "phpinfo() page", "MEDIUM", r"phpinfo\(\)|PHP Version"),
    ("info.php", "phpinfo() page", "MEDIUM", r"phpinfo\(\)|PHP Version"),
    ("crossdomain.xml", "Flash cross-domain policy", "LOW", r"allow-access-from\s+domain=\"\*\""),
    ("clientaccesspolicy.xml", "Silverlight cross-domain policy", "LOW", r"<domain\s+uri=\"\*\""),
    ("_framework/blazor.boot.json", "Blazor WASM manifest (lists downloadable DLLs)", "LOW", r"\"(assembly|resources)\""),
    ("swagger/index.html", "Swagger UI", "LOW", r"swagger"),
    ("swagger/v1/swagger.json", "OpenAPI definition", "LOW", r"\"(swagger|openapi)\""),
    ("robots.txt", "robots.txt (review for hidden paths)", "INFO", r"(dis)?allow\s*:"),
]

# ASP.NET diagnostic handlers: (path, description, severity, signature)
ASPNET_HANDLERS = [
    ("trace.axd", "ASP.NET trace viewer (exposes requests, cookies, session IDs, physical paths)",
     "HIGH", r"Application Trace|Trace Information|Requests to this Application|Physical Directory"),
    ("elmah.axd", "ELMAH error log (exposes stack traces, cookies, server variables)",
     "HIGH", r"Error Log for|ELMAH"),
    ("glimpse.axd", "Glimpse diagnostics", "MEDIUM", r"Glimpse"),
    ("errorlog.axd", "ELMAH error log (alternate path)", "HIGH", r"Error Log for|ELMAH"),
]

# Telerik UI for ASP.NET AJAX handlers.
TELERIK_PROBES = [
    ("Telerik.Web.UI.WebResource.axd?type=rau", "RadAsyncUpload handler (CVE-2017-11317, CVE-2019-18935 if version is vulnerable)",
     "HIGH", r"RadAsyncUpload handler is registered"),
    ("Telerik.Web.UI.DialogHandler.aspx", "Telerik DialogHandler (CVE-2017-9248 if version is vulnerable)",
     "MEDIUM", r"Loading the dialog|Error parsing dialog|dialogParametersHolder|Telerik"),
    ("Telerik.Web.UI.SpellCheckHandler.axd", "Telerik SpellCheckHandler", "LOW", r"Telerik|SpellCheck"),
    ("ChartImage.axd", "Telerik ChartImage handler", "LOW", r"Telerik|Chart"),
]

# DLLs commonly present in /bin of ASP.NET MVC / WebForms applications.
COMMON_BIN_DLLS = [
    "App_Code.dll", "Newtonsoft.Json.dll", "EntityFramework.dll", "System.Web.Mvc.dll",
    "Microsoft.Owin.dll", "Antlr3.Runtime.dll", "WebGrease.dll", "System.Web.Optimization.dll",
    "log4net.dll", "Telerik.Web.UI.dll",
]

# Directories probed for listing and for protected-folder bypasses (in addition
# to whatever content discovery finds).
COMMON_DIRS = [
    "images", "img", "css", "js", "scripts", "assets", "content", "uploads", "upload",
    "files", "docs", "documents", "backup", "backups", "temp", "tmp", "logs", "data",
    "admin", "administrator", "private", "secure", "internal", "test", "dev",
    "aspnet_client", "bin", "App_Data", "App_Code",
]

DANGEROUS_METHODS = ["PUT", "DELETE", "TRACE", "TRACK", "PROPFIND", "PROPPATCH",
                     "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH"]

# Paths that commonly issue a redirect, used for HTTP/1.0 no-Host IP disclosure.
REDIRECT_PROBE_PATHS = ["/", "/aspnet_client", "/images", "/owa", "/ecp", "/owa/",
                        "/autodiscover/autodiscover.xml", "/rpc", "/exchange", "/certsrv"]

# Endpoints that often answer with NTLM authentication on IIS/Exchange.
NTLM_PATHS = ["/", "/ews/", "/autodiscover/autodiscover.xml", "/rpc/", "/mapi/",
              "/Microsoft-Server-ActiveSync", "/oab/", "/owa/", "/ecp/", "/certsrv/",
              "/adfs/services/trust/2005/windowstransport", "/ReportServer", "/_windows/default.aspx",
              "/wsman", "/RDWeb/", "/sharepoint/"]

# YSOD / detailed error page markers.
ERROR_MARKERS = {
    "ASP.NET yellow screen of death": r"Server Error in '.*' Application",
    "Stack trace": r"Stack Trace:|\[\w+Exception[:\]]|   at System\.",
    ".NET framework version": r"Microsoft \.NET Framework Version:\s*[\d.]+",
    "ASP.NET version": r"ASP\.NET Version:\s*[\d.]+",
    "Source code excerpt": r"Source Error:|Source File:",
    "Physical path": r"[A-Za-z]:\\[^<\"\s]*(inetpub|wwwroot|\\Sites?\\|\\web)",
    "IIS detailed error": r"Detailed Error Information|Physical Path|Logon Method|Requested URL",
    "Request validation error": r"potentially dangerous Request\.(Path|Form|QueryString)",
}

DIR_LISTING_MARKERS = [r"\[To Parent Directory\]", r"<title>[^<]*- /[^<]*</title>",
                       r"<h1>Index of /", r"Directory Listing For", r"<pre><A HREF=\"/"]

IIS_DEFAULT_PAGE_MARKERS = [r"IIS Windows Server", r"Internet Information Services",
                            r"Welcome to IIS", r"iisstart\.png", r"iis-85\.png", r"iis-8\.png",
                            r"welcome\.png\"\s+alt=\"IIS"]
