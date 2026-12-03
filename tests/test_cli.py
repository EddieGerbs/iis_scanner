import json

from iisscan import cli


def test_cli_scan_writes_reports(mock_server, tmp_path, capsys):
    out = tmp_path / "r.json"
    html = tmp_path / "r.html"
    md = tmp_path / "r.md"
    rc = cli.main([mock_server("vulnerable"), "--no-shortscan", "--checks", "fingerprint,sensitive-files",
                   "--json", str(out), "--html", str(html), "--md", str(md), "--timeout", "5"])
    assert rc == 0
    doc = json.loads(out.read_text())
    assert doc["status"] == "done" and doc["findings"] and doc["manual"]
    assert "<html" in html.read_text() and "# IIS Scanner report" in md.read_text()


def test_cli_rejects_unknown_check():
    import pytest
    with pytest.raises(SystemExit):
        cli.main(["http://x", "--checks", "nope"])


def test_no_em_dashes_in_user_facing_files():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    files = list((root / "iisscan").rglob("*.py")) + list((root / "iisscan" / "web").rglob("*.html")) + \
        list((root / "iisscan" / "web").rglob("*.js")) + [root / "README.md"]
    bad = [str(f) for f in files if "—" in f.read_text(encoding="utf-8")]
    assert not bad
