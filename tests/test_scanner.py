import shutil
import subprocess

import pytest

from iisscan import tools
from iisscan.scanner import CHECK_ORDER, CHECKS, ScanOptions, Scanner, parse_ntlm_challenge
from mock_iis import ntlm_type2


def scan(url, **kw):
    kw.setdefault("shortscan", False)
    kw.setdefault("timeout", 5)
    events = []
    s = Scanner(ScanOptions(url=url, **kw), emit=lambda e, p: events.append((e, p)))
    summary = s.run()
    return s.findings, summary, events


def issues(findings):
    return {f.check: f for f in findings if f.status == "VULNERABLE"}


def test_all_checks_registered():
    assert set(CHECK_ORDER) == set(CHECKS)


def test_vulnerable_target(mock_server):
    findings, summary, events = scan(mock_server("vulnerable"))
    assert summary["status"] == "done"
    vuln = issues(findings)
    expected = {"fingerprint", "verbose-errors", "debug", "methods", "ms15-034", "internal-ip", "ntlm",
                "sensitive-files", "aspnet-handlers", "telerik", "dir-listing", "bin-dll", "auth-bypass",
                "machinekey", "tilde", "cookies", "default-page"}
    assert expected <= set(vuln), expected - set(vuln)
    names = {f.name for f in findings}
    assert "Known machine key / secret" in names
    assert "Exposed: /web.config" in names
    ip = next(f for f in findings if f.check == "internal-ip")
    assert any("192.168.5.237" in e for e in ip.evidence)
    ntlm = next(f for f in findings if f.check == "ntlm")
    assert any("contoso.local" in e for e in ntlm.evidence)
    # manual checklist is prioritised from findings
    prio = {m["id"] for m in summary["manual"] if m["priority"]}
    assert {"shortname-completion", "machinekey-abuse", "telerik", "ntfs-auth-bypass"} <= prio
    assert [e for e, _ in events][0] == "start" and events[-1][0] == "done"


def test_hardened_target_has_no_false_positives(mock_server):
    findings, summary, _ = scan(mock_server("hardened"))
    vuln = issues(findings)
    # plain http without redirect is a real finding; nothing else should fire
    assert set(vuln) <= {"https-redirect"}, {k: v.name for k, v in vuln.items()}


def test_catchall_target_has_no_false_positives(mock_server):
    findings, summary, _ = scan(mock_server("catchall"))
    vuln = issues(findings)
    assert set(vuln) <= {"https-redirect", "security-headers"}, {k: v.name for k, v in vuln.items()}


def test_intrusive_put(mock_server):
    findings, _, _ = scan(mock_server("vulnerable"), checks=["methods"], intrusive=True)
    put = [f for f in findings if f.name == "Arbitrary file upload (PUT)"]
    assert put and put[0].severity == "CRITICAL"


def test_unreachable():
    findings, summary, _ = scan("http://127.0.0.1:9/", timeout=2)
    assert summary["status"] == "error"
    assert findings[0].status == "ERROR"


def test_check_selection(mock_server):
    findings, _, events = scan(mock_server("vulnerable"), checks=["fingerprint", "debug"])
    sections = [p["id"] for e, p in events if e == "section"]
    assert sections == ["fingerprint", "debug"]


def test_parse_ntlm():
    info = parse_ntlm_challenge(ntlm_type2())
    assert info["NetBIOS domain"] == "CONTOSO"
    assert info["DNS computer"] == "web01.contoso.local"
    assert info["Windows version"] == "10.0 build 17763"
    assert parse_ntlm_challenge("bm90bnRsbQ==") is None


@pytest.mark.skipif(not tools.find_shortscan(), reason="shortscan not installed")
def test_shortscan_enumeration(mock_server):
    findings, _, _ = scan(mock_server("vulnerable"), checks=["tilde"], shortscan=True, shortscan_timeout=120)
    f = next(f for f in findings if f.check == "tilde")
    assert f.status == "VULNERABLE"
    assert any("WEB.CONFIG" in e for e in f.evidence)
    assert any(e.startswith("shortscan: vulnerable") for e in f.evidence)


@pytest.mark.skipif(not tools.find_shortscan(), reason="shortscan not installed")
def test_shortscan_not_vulnerable(mock_server):
    findings, _, _ = scan(mock_server("hardened"), checks=["tilde"], shortscan=True, shortscan_timeout=120)
    f = next(f for f in findings if f.check == "tilde")
    assert f.status == "PASS"
    assert any("not vulnerable" in e for e in f.evidence)
