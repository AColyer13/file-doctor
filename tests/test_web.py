"""The local web UI returns an estimate before per-file results."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from filedoctor.webapp import app

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_health_and_streamed_scan():
    client = TestClient(app)
    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["content_upload"] is False
    assert body["yara"]["rules_loaded"] >= 1

    broken = (FIXTURES / "broken.json").read_bytes()
    clean = (FIXTURES / "clean.txt").read_bytes()
    response = client.post(
        "/api/scan/stream",
        files=[
            ("files", ("broken.json", broken, "application/json")),
            ("files", ("clean.txt", clean, "text/plain")),
        ],
        data={"cloud": "true", "vt": "false", "model": "gpt-4.1-mini"},
    )
    assert response.status_code == 200
    events = [json.loads(line) for line in response.text.splitlines() if line.strip()]
    assert events[0]["event"] == "estimate"
    assert events[0]["estimate"]["content_uploaded"] is False
    assert events[0]["estimate"]["selected_plan"] == "cloud"
    assert events[0]["estimate"]["local"]["usd"] == "0.00000000"
    file_events = [event for event in events if event["event"] == "file"]
    assert len(file_events) == 2
    broken_report = next(event["file"] for event in file_events if event["file"]["path"] == "broken.json")
    assert broken_report["debug"]["errors"][0]["line"] == 4
    assert broken_report["malware"]["verdict"] == "clean"
    clean_report = next(event["file"] for event in file_events if event["file"]["path"] == "clean.txt")
    assert clean_report["malware"]["verdict"] == "clean"
    assert events[-1]["event"] == "done"
    assert "unit-test-key" not in response.text

    page = client.get("/")
    assert page.status_code == 200
    assert "File Doctor" in page.text
    assert "not uploaded" in page.text.lower() or "does not upload" in page.text.lower() or "does not call a model" in page.text.lower()
