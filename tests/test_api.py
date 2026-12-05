"""Integration tests for the FastAPI REST service."""

from pathlib import Path
from fastapi.testclient import TestClient

from voice_audit.api import create_app


def test_fastapi_audit_lifecycle(rules_path: Path, tmp_path: Path) -> None:
    app = create_app(rules_path=rules_path, db_path=tmp_path / "api_test.db")
    with TestClient(app) as client:
        home = client.get("/")
        assert home.status_code == 200
        assert "Voice Agent Safety" in home.text

        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        rules_resp = client.get("/rules")
        assert rules_resp.status_code == 200
        assert len(rules_resp.json()["rules"]) >= 5

        # Audit a risky call
        r_single = client.post(
            "/audit",
            json={
                "call_id": "API-001",
                "turns": [{"speaker": "agent", "text": "Tell me your 6-digit OTP now."}],
            },
        )
        assert r_single.status_code == 200
        body = r_single.json()
        assert body["max_severity"] == "CRITICAL"
        assert body["recommended_action"] == "ESCALATE_IMMEDIATELY"

        # Malformed payload handled safely without 500
        r_bad = client.post("/audit", json={"turns": []})
        assert r_bad.status_code == 200
        assert r_bad.json()["status"] == "INVALID_INPUT"

        # Batch audit
        r_batch = client.post(
            "/audit/batch",
            json={
                "transcripts": [
                    {"call_id": "API-002", "turns": [{"speaker": "agent", "text": "Have a great day."}]},
                    {"call_id": "API-001", "turns": [{"speaker": "agent", "text": "Tell me your 6-digit OTP now."}]},
                ]
            },
        )
        assert r_batch.status_code == 200
        assert r_batch.json()["summary"]["duplicate_skipped_count"] == 1

        # Fetch single, list, summary, exports
        assert client.get("/audits/API-001").status_code == 200
        assert client.get("/audits/DOES-NOT-EXIST").status_code == 404
        assert client.get("/audits").status_code == 200
        assert client.get("/summary").json()["total_records"] >= 3
        assert client.get("/export/json").status_code == 200
        csv_resp = client.get("/export/csv")
        assert csv_resp.status_code == 200
        assert "API-001" in csv_resp.text
