"""End-to-end scans, including the fixtures the product is required to handle."""

from __future__ import annotations

import ast
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

from filedoctor.engine import scan_path
from filedoctor.pricing import build_estimate, price_tokens
from filedoctor.config import load_pricing

FIXTURES = Path(__file__).resolve().parent / "fixtures"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def test_eicar_is_detected():
    report = scan_path(FIXTURES / "eicar.com")
    assert report["content_uploaded"] is False
    item = report["files"][0]
    assert item["sha256"] == EICAR_SHA256
    assert item["malware"]["verdict"] == "malicious"
    rules = [match["rule"] for match in item["malware"]["yara"]["matches"]]
    assert "eicar" in rules
    clam = item["malware"]["clamav"]
    if clam["available"] and not clam.get("error"):
        assert clam["infected"] is True
        assert "eicar" in (clam["signature"] or "").lower()
    assert item["malware"]["virustotal"]["queried"] is False


def test_clean_file_stays_clean():
    report = scan_path(FIXTURES / "clean.txt")
    item = report["files"][0]
    assert item["malware"]["verdict"] == "clean"
    assert item["debug"]["ok"] is True
    assert item["debug"]["format"] == "text"
    assert item["traits"] == []
    assert item["malware"]["yara"]["matches"] == []
    assert item["magic"]["basis"] == "text-content"
    assert item["malware"]["clamav"].get("infected") is False


def test_malformed_json_reports_line_and_offset():
    report = scan_path(FIXTURES / "broken.json")
    item = report["files"][0]
    assert item["debug"]["ok"] is False
    assert item["debug"]["format"] == "json"
    error = item["debug"]["errors"][0]
    assert error["line"] == 4
    assert error["column"] == 1
    assert error["offset"] == 41
    assert item["malware"]["verdict"] == "clean"
    assert item["magic"]["kind"] == "text"
    assert item["magic"]["basis"] == "text-content"


def test_macro_docx_is_flagged_and_not_executed():
    report = scan_path(FIXTURES / "macro.docx")
    item = report["files"][0]
    assert item["magic"]["kind"] == "docx"
    assert item["magic"]["basis"] == "magic-bytes"
    ids = {trait["id"] for trait in item["traits"]}
    assert "office_macro" in ids
    assert item["malware"]["verdict"] in {"suspicious", "malicious"}
    detail = next(trait["detail"] for trait in item["traits"] if trait["id"] == "office_macro")
    assert "not executed" in detail.lower() or "not opened" in detail.lower()
    assert item["debug"]["format"] == "docx"


def test_estimate_is_computed_before_deep_analysis(monkeypatch, tmp_path):
    import filedoctor.engine as engine

    order = []
    real_estimate = engine.build_estimate
    real_analyze = engine.analyze_prepared

    def wrap_estimate(*args, **kwargs):
        order.append("estimate")
        return real_estimate(*args, **kwargs)

    def wrap_analyze(*args, **kwargs):
        order.append("analyze")
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(engine, "build_estimate", wrap_estimate)
    monkeypatch.setattr(engine, "analyze_prepared", wrap_analyze)
    target = tmp_path / "note.json"
    target.write_text('{"ok": true}\n', encoding="utf-8")
    report = scan_path(target)
    assert order[0] == "estimate"
    assert "analyze" in order
    assert order.index("estimate") < order.index("analyze")
    assert report["estimate"]["content_uploaded"] is False
    assert report["files"][0]["debug"]["ok"] is True


def test_cloud_plan_does_not_upload(tmp_path):
    target = tmp_path / "note.txt"
    target.write_text("hello\n", encoding="utf-8")
    report = scan_path(target, cloud=True, model="gpt-4o-mini")
    assert report["plan"] == "cloud"
    assert report["content_uploaded"] is False
    assert report["estimate"]["selected_plan"] == "cloud"
    assert report["estimate"]["cloud"]["selected_model"] == "gpt-4o-mini"
    assert float(report["estimate"]["local"]["usd"]) == 0


def test_python_file_is_parsed_not_executed(tmp_path):
    marker = tmp_path / "should-not-exist"
    script = tmp_path / "touch.py"
    script.write_text(
        "from pathlib import Path\nPath(%r).write_text('x')\n" % str(marker),
        encoding="utf-8",
    )
    report = scan_path(script)
    assert not marker.exists()
    assert report["files"][0]["debug"]["format"] == "python"
    assert report["files"][0]["debug"]["ok"] is True
    broken = tmp_path / "broken.py"
    broken.write_text("def (\n", encoding="utf-8")
    parsed = scan_path(broken)
    error = parsed["files"][0]["debug"]["errors"][0]
    assert parsed["files"][0]["debug"]["ok"] is False
    assert error["line"] == 1


def test_shell_script_is_not_executed(tmp_path):
    marker = tmp_path / "pwned"
    script = tmp_path / "run.sh"
    script.write_text("#!/bin/sh\ntouch %s\n" % marker, encoding="utf-8")
    scan_path(script)
    assert not marker.exists()


def test_disguised_executable_and_double_extension(tmp_path):
    payload = bytearray(128)
    payload[0:2] = b"MZ"
    payload[0x3C:0x40] = (0x40).to_bytes(4, "little")
    payload[0x40:0x44] = b"PE\x00\x00"
    disguised = tmp_path / "photo.jpg"
    disguised.write_bytes(payload)
    report = scan_path(disguised)
    item = report["files"][0]
    assert item["magic"]["kind"] == "pe"
    assert "executable_disguised" in {trait["id"] for trait in item["traits"]}
    assert item["malware"]["verdict"] == "suspicious"

    lure = tmp_path / "invoice.pdf.exe"
    lure.write_text("not really a pdf\n", encoding="utf-8")
    lure_report = scan_path(lure)
    ids = {trait["id"] for trait in lure_report["files"][0]["traits"]}
    assert "double_extension" in ids
    assert lure_report["files"][0]["malware"]["verdict"] == "suspicious"


def test_pdf_javascript_is_flagged(tmp_path):
    from pypdf import PdfWriter
    from pypdf.actions import JavaScript

    path = tmp_path / "form.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_open_action(JavaScript("app.alert('filedoctor');"))
    with path.open("wb") as handle:
        writer.write(handle)
    report = scan_path(path)
    item = report["files"][0]
    assert item["magic"]["kind"] == "pdf"
    assert "pdf_javascript" in {trait["id"] for trait in item["traits"]}
    assert item["malware"]["verdict"] == "suspicious"
    assert any(trait.get("offset") is not None for trait in item["traits"])


def _zip_bomb() -> bytes:
    import io
    import struct

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("big.txt", b"hi")
    data = bytearray(buffer.getvalue())
    # Local header uncompressed size is a 4-byte little-endian field at offset 22.
    struct.pack_into("<I", data, 22, 2_000_000_000)
    central = data.find(b"PK\x01\x02")
    struct.pack_into("<I", data, central + 24, 2_000_000_000)
    return bytes(data)


def test_archive_bomb_is_not_inflated(monkeypatch, tmp_path):
    path = tmp_path / "bomb.zip"
    path.write_bytes(_zip_bomb())
    calls = {"read": 0}
    real_read = zipfile.ZipFile.read

    def counting_read(self, name, pwd=None):
        calls["read"] += 1
        return real_read(self, name, pwd)

    monkeypatch.setattr(zipfile.ZipFile, "read", counting_read)
    report = scan_path(path)
    item = report["files"][0]
    assert "archive_bomb" in {trait["id"] for trait in item["traits"]}
    assert item["malware"]["verdict"] == "suspicious"
    assert calls["read"] == 0
    assert item["debug"]["details"].get("decompressed") is False


def test_virustotal_lookup_sends_hash_only(monkeypatch, tmp_path):
    target = tmp_path / "plain.txt"
    target.write_text("hash me\n", encoding="utf-8")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "unit-test-key")
    captured = {}

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, _limit):
            return (
                b'{"data":{"attributes":{"last_analysis_stats":'
                b'{"malicious":0,"suspicious":0,"harmless":2,"undetected":1}}}}'
            )

    def fake_urlopen(request, timeout=0):
        captured["request"] = request
        captured["timeout"] = timeout
        return _Response()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    report = scan_path(target, vt=True)
    request = captured["request"]
    digest = report["files"][0]["sha256"]
    assert request.get_method() == "GET"
    assert request.data is None
    assert request.full_url == f"https://www.virustotal.com/api/v3/files/{digest}"
    assert "unit-test-key" not in str(report)
    vt = report["files"][0]["malware"]["virustotal"]
    assert vt["queried"] is True
    assert vt["malicious"] == 0


def test_prices_follow_the_config_and_the_published_tiers():
    pricing = load_pricing()
    by_id = {model["id"]: model for model in pricing["models"]}
    text = (Path(__file__).resolve().parents[1] / "config" / "pricing.yaml").read_text(encoding="utf-8")
    for url in (
        "https://developers.openai.com/api/docs/pricing",
        "https://platform.claude.com/docs/en/about-claude/pricing",
        "https://ai.google.dev/gemini-api/docs/pricing",
        "https://docs.virustotal.com/reference/public-vs-premium-api",
    ):
        assert url in text
    assert "2026-11-11" in text

    files = [
        {
            "skipped": False,
            "size": 400,
            "tokens": {"input_tokens": 450, "output_tokens": 800, "basis": "text"},
        }
    ]
    # 450/1e6*0.15 + 800/1e6*0.60 = 0.0005475
    estimate = build_estimate(
        files,
        plan="cloud",
        model_id="gpt-4o-mini",
        clam_engine="clamdscan",
        pricing=pricing,
        on=date(2026, 11, 11),
    )
    row = next(model for model in estimate["cloud"]["models"] if model["id"] == "gpt-4o-mini")
    assert row["usd"] == "0.00054750"
    assert row["input_usd_per_million"] == "0.15000000"
    assert row["output_usd_per_million"] == "0.60000000"
    assert estimate["local"]["usd"] == "0.00000000"
    assert estimate["content_uploaded"] is False
    scanner = estimate["cloud"]["scanners"][0]
    assert scanner["uploads_content"] is False
    assert scanner["usd"] == "0.00000000"

    haiku = by_id["claude-haiku-5.5"]
    small = price_tokens(haiku, 1000, 800, date(2026, 11, 11))
    large = price_tokens(haiku, 100_001, 800, date(2026, 11, 11))
    assert small["input_usd_per_million"] == "0.10000000"
    assert large["input_usd_per_million"] == "0.50000000"
    assert large["output_usd_per_million"] == "2.50000000"

    argon = by_id["gemini-4-argon"]
    promo = price_tokens(argon, 1000, 800, date(2026, 11, 11))
    later = price_tokens(argon, 1000, 800, date(2026, 12, 1))
    assert promo["input_usd_per_million"] == "2.00000000"
    assert promo["output_usd_per_million"] == "10.00000000"
    assert later["input_usd_per_million"] == "4.00000000"
    assert later["output_usd_per_million"] == "20.00000000"


def test_yaml_aliases_and_xml_entities_are_rejected(tmp_path):
    yaml_path = tmp_path / "bomb.yaml"
    yaml_path.write_text("a: &a [1, 2]\nb: *a\n", encoding="utf-8")
    yaml_report = scan_path(yaml_path)
    assert yaml_report["files"][0]["debug"]["ok"] is False

    xml_path = tmp_path / "bomb.xml"
    xml_path.write_text(
        """<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>
<lolz>&lol2;</lolz>
""",
        encoding="utf-8",
    )
    xml_report = scan_path(xml_path)
    assert xml_report["files"][0]["debug"]["ok"] is False


def test_ast_module_does_not_execute():
    ran = {}

    def boom():
        ran["yes"] = True

    tree = ast.parse("boom()")
    assert "yes" not in ran
    assert isinstance(tree, ast.AST)
