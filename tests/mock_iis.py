"""A small HTTP server that imitates IIS behaviour for tests and demos.

Modes:
  vulnerable  IIS 8.5 with most issues the scanner looks for
  hardened    returns plain 404s and no disclosure (false-positive test)
  catchall    returns the same 200 page for every path (soft-404 test)

Run standalone: python3 tests/mock_iis.py [port] [mode]
"""

import base64
import fnmatch
import re
import struct
import sys
import threading
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KNOWN_VIEWSTATE = "/wEPDwUJODExMDE5NzY5ZGQMKS6jehX5HkJgXxrPh09vumNTKQ=="
SHORTNAMES = ["SECRET~1.ZIP", "ADMINI~1", "WEB~1.CON"]

ROOT_PAGE = f"""<html><head><title>Contoso</title></head><body>
<form method="post" action="./default.aspx">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="{KNOWN_VIEWSTATE}" />
<input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="EDD8C9AE" />
</form><img src="/iisstart.png"><script src="/Telerik.Web.UI.WebResource.axd?d=x"></script>
Telerik.Web.UI, Version=2016.2.504.40</body></html>"""

ASPNET_404 = """<html><head><title>The resource cannot be found.</title></head><body>
<h1>Server Error in '/' Application.</h1><h2><i>The resource cannot be found.</i></h2>
<b>Requested URL: </b>/x.aspx<br><br><hr><b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4465.0
</body></html>"""

IIS_404 = """<!DOCTYPE html><html><head><title>IIS 8.5 Detailed Error - 404.0 - Not Found</title></head><body>
<h3>HTTP Error 404.0 - Not Found</h3><h4>Detailed Error Information:</h4>
<table><tr><th>Module</th><td>IIS Web Core</td></tr><tr><th>Physical Path</th><td>C:\\inetpub\\wwwroot\\x.txt</td></tr>
<tr><th>Logon Method</th><td>Anonymous</td></tr></table></body></html>"""

WEB_CONFIG = """<?xml version="1.0"?><configuration><system.web>
<machineKey validationKey="ABC" decryptionKey="DEF" validation="SHA1"/>
<compilation debug="true"/></system.web><runtime><assemblyBinding>
<dependentAssembly><assemblyIdentity name="Contoso.Web" publicKeyToken="x"/></dependentAssembly>
</assemblyBinding></runtime><connectionStrings><add name="db" connectionString="Server=sql01;Password=P@ss"/></connectionStrings>
</configuration>"""


def ntlm_type2() -> str:
    def av(i, s):
        b = s.encode("utf-16-le")
        return struct.pack("<HH", i, len(b)) + b
    info = av(2, "CONTOSO") + av(1, "WEB01") + av(4, "contoso.local") + av(3, "web01.contoso.local") + struct.pack("<HH", 0, 0)
    target = "CONTOSO".encode("utf-16-le")
    flags = 0x00000001 | 0x02000000 | 0x00800000
    hdr_len = 56
    msg = b"NTLMSSP\x00" + struct.pack("<I", 2)
    msg += struct.pack("<HHI", len(target), len(target), hdr_len)
    msg += struct.pack("<I", flags) + b"\x11" * 8 + b"\x00" * 8
    msg += struct.pack("<HHI", len(info), len(info), hdr_len + len(target))
    msg += bytes([10, 0]) + struct.pack("<H", 17763) + b"\x00\x00\x00\x0f"
    return base64.b64encode(msg + target + info).decode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    mode = "vulnerable"
    store = {}

    def log_message(self, *a):
        pass

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.handle_any
        raise AttributeError(name)

    # ── response helpers ──
    def send(self, status, body=b"", headers=None, ctype="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response_only(status)
        hdrs = {"Content-Type": ctype, "Content-Length": str(len(body))}
        if self.mode == "vulnerable":
            hdrs.update({"Server": "Microsoft-IIS/8.5", "X-Powered-By": "ASP.NET"})
        hdrs.update(headers or {})
        for k, v in hdrs.items():
            if isinstance(v, list):
                for x in v:
                    self.send_header(k, x)
            else:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    # ── dispatch ──
    def handle_any(self):
        data = self.body()
        if self.mode == "hardened":
            return self.hardened()
        if self.mode == "catchall":
            return self.send(200, "<html><body><div id=app>Loading</div></body></html>")
        return self.vulnerable(data)

    def hardened(self):
        if self.path == "/" and self.command in ("GET", "HEAD"):
            return self.send(200, "<html><body>Welcome</body></html>", {
                "Strict-Transport-Security": "max-age=1", "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
        if self.command not in ("GET", "HEAD", "POST"):
            return self.send(405, "Method not allowed")
        return self.send(404, "Not found")

    def vulnerable(self, data):
        p, cmd = self.path, self.command
        host = self.headers.get("Host")
        low = p.lower()

        # HTTP.sys behaviour for odd Host headers
        if self.request_version == "HTTP/1.1" and host is not None and host.strip() == "":
            return self.send(400, "<h2>Bad Request - Invalid Hostname</h2>",
                             {"Server": "Microsoft-HTTPAPI/2.0"})
        if host and host.endswith(".invalid"):
            return self.send(404, "<h2>Not Found</h2><p>HTTP Error 404. The requested resource is not found.</p>",
                             {"Server": "Microsoft-HTTPAPI/2.0"})
        # HTTP/1.0 without Host: courtesy redirect with the internal IP
        if self.request_version == "HTTP/1.0" and host is None and low in ("/images", "/owa"):
            return self.send(301, "moved", {"Location": f"http://192.168.5.237{p}/"})

        # tilde shortname behaviour: wildcard segments match 8.3 names
        seg = p.split("?", 1)[0].lstrip("/").split("/", 1)[0]
        if "*" in seg or "~" in seg:
            pat = unquote(seg).upper()
            hit = any(fnmatch.fnmatchcase(n, pat) for n in SHORTNAMES)
            return self.send(404 if hit else 400, "x")

        if cmd == "DEBUG":
            return self.send(200, "OK", ctype="text/plain")
        if cmd == "OPTIONS":
            return self.send(200, "", {"Allow": "OPTIONS, TRACE, GET, HEAD, POST, PROPFIND, PUT, DELETE, MOVE",
                                       "DAV": "1,2", "MS-Author-Via": "DAV"})
        if cmd == "PROPFIND":
            return self.send(207, "<?xml version=\"1.0\"?><a:multistatus xmlns:a=\"DAV:\"/>", ctype="text/xml")
        if cmd == "PUT":
            self.store[p] = data
            return self.send(201, "")
        if cmd == "MOVE":
            dest = re.sub(r"^https?://[^/]+", "", self.headers.get("Destination", ""))
            if p in self.store:
                self.store[dest] = self.store.pop(p)
                return self.send(201, "")
            return self.send(404, "")
        if cmd == "DELETE":
            self.store.pop(p, None)
            return self.send(204, "")
        if p in self.store:
            return self.send(200, self.store[p], ctype="text/plain")

        if self.headers.get("Range") == "bytes=0-18446744073709551615":
            return self.send(416, "<h2>Requested Range Not Satisfiable</h2>")

        auth = self.headers.get("Authorization", "")
        if low.startswith("/ews/"):
            if auth.startswith("NTLM "):
                return self.send(401, "", {"WWW-Authenticate": f"NTLM {ntlm_type2()}"})
            return self.send(401, "", {"WWW-Authenticate": ["Negotiate", "NTLM"]})

        if low in ("/admin:$i30:$index_allocation/", "/admin::$index_allocation/"):
            return self.send(200, "<h1>Admin panel</h1>" + "x" * 500)
        if low in ("/admin", "/admin/"):
            return self.send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="admin"'})

        if low.startswith("/(s(") and low.endswith(".dll"):
            return self.send(200, b"MZ\x90\x00" + b"\x00" * 100, ctype="application/octet-stream")
        if low.startswith("/(s(iisscan))/"):
            low = "/"
        if low == "/":
            return self.send(200, ROOT_PAGE, {"Set-Cookie": "ASP.NET_SessionId=abc; path=/",
                                              "X-AspNet-Version": "4.0.30319",
                                              "X-SourceFiles": "=?UTF-8?B?QzpcaW5ldHB1Ylx3d3dyb290?="})
        if low == "/iisstart.htm":
            return self.send(200, "<title>IIS Windows Server</title><img src=iisstart.png>")
        if low == "/iisstart.png":
            return self.send(200, b"\x89PNG", ctype="image/png")
        if low == "/trace.axd":
            return self.send(200, "<h1>Application Trace</h1><h2>Requests to this Application</h2>")
        if low == "/web.config":
            return self.send(200, WEB_CONFIG, ctype="application/xml")
        if low == "/images":
            return self.send(301, "moved", {"Location": "http://%s/images/" % host})
        if low == "/images/":
            return self.send(200, "<html><head><title>localhost - /images/</title></head><body><pre>"
                                  "<A HREF=\"/\">[To Parent Directory]</A><br></pre></body></html>")
        if low.startswith("/telerik.web.ui.webresource.axd?type=rau"):
            return self.send(200, '{ "message" : "RadAsyncUpload handler is registered succesfully, however, '
                                  'it may not be accessed directly." }', ctype="application/json")
        if low.split("?")[0].endswith(".aspx"):
            return self.send(404, ASPNET_404)
        return self.send(404, IIS_404)


def serve(port=0, mode="vulnerable"):
    handler = type("H", (Handler,), {"mode": mode, "store": {}})
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    mode = sys.argv[2] if len(sys.argv) > 2 else "vulnerable"
    s = serve(port, mode)
    print(f"mock IIS ({mode}) on http://127.0.0.1:{port}/")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        s.shutdown()
