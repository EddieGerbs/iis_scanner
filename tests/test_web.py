import time

import pytest

flask = pytest.importorskip("flask")

from iisscan.web.app import create_app  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path))
    app.testing = True
    return app.test_client()


def wait_done(client, sid, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        d = client.get(f"/api/scans/{sid}").get_json()
        if d["status"] not in ("queued", "running"):
            return d
        time.sleep(0.5)
    raise AssertionError("scan did not finish")


def test_pages_and_prefix(client):
    r = client.get("/", headers={"X-Forwarded-Prefix": "/m/iis"})
    assert r.status_code == 200
    assert b'data-base="/m/iis"' in r.data and b"/m/iis/static/app.js" in r.data
    assert "Content-Security-Policy" in r.headers
    info = client.get("/api/info").get_json()
    assert len(info["checks"]) >= 20


def test_rejects_non_json_and_bad_input(client):
    assert client.post("/api/scans", data={"url": "http://x"}).status_code == 415
    assert client.post("/api/scans", json={"url": "ftp://x"}).status_code == 400
    assert client.post("/api/scans", json={"url": "http://x", "wordlist": "/etc/passwd"}).status_code == 400
    assert client.get("/api/scans/../../etc").status_code == 404


def test_scan_lifecycle(client, mock_server):
    r = client.post("/api/scans", json={"url": mock_server("vulnerable"), "shortscan": False,
                                        "checks": ["fingerprint", "debug", "machinekey"],
                                        "headers": "Cookie: secret=1"})
    assert r.status_code == 201
    sid = r.get_json()["id"]
    d = wait_done(client, sid)
    assert d["status"] == "done"
    assert d["options"]["headers"]["Cookie"] == "<redacted>"
    assert d["counts"]["CRITICAL"] >= 1
    m = d["manual"][0]["id"]
    r = client.post(f"/api/scans/{sid}/manual/{m}", json={"status": "vulnerable", "notes": "seen"})
    assert r.get_json()["status"] == "vulnerable"
    assert client.post(f"/api/scans/{sid}/manual/{m}", json={"status": "bogus"}).status_code == 400
    for fmt in ("html", "md", "json"):
        rr = client.get(f"/api/scans/{sid}/report.{fmt}")
        assert rr.status_code == 200 and b"seen" in rr.data
    assert any(s["id"] == sid for s in client.get("/api/scans").get_json())
    assert client.delete(f"/api/scans/{sid}", json={}).status_code == 200
    assert client.get(f"/api/scans/{sid}").status_code == 404
