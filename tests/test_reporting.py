"""Tests for JSON and CSV report export and CLI summary formatting."""

import csv
import json
from pathlib import Path

from voice_audit.processor import AuditProcessor
from voice_audit.reporting import export_csv_report, export_json_report, format_cli_summary
from voice_audit.storage import compute_summary


def test_json_and_csv_report_exports(processor: AuditProcessor, tmp_path: Path) -> None:
    results = processor.audit_batch(
        [
            {"call_id": "REP-1", "turns": [{"speaker": "agent", "text": "Thank you for calling."}]},
            {"call_id": "REP-2", "turns": [{"speaker": "agent", "text": "Please give me your OTP."}]},
        ],
        persist=True,
    )
    summary = compute_summary(results)

    json_path = export_json_report(results, summary, tmp_path / "report.json")
    csv_path = export_csv_report(results, tmp_path / "report.csv")

    parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed_json["summary"]["total_records"] == 2
    assert len(parsed_json["results"]) == 2

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    call_ids = {r["call_id"] for r in rows}
    assert call_ids == {"REP-1", "REP-2"}

    cli_text = format_cli_summary(summary)
    assert "Total Records" in cli_text
    assert "Flagged Calls" in cli_text
