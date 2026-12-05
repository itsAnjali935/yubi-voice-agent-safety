"""Report generation (JSON, CSV, and human-readable CLI summaries)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Sequence

from voice_audit.models import BatchAuditSummary, CallAuditResult


def export_json_report(
    results: Sequence[CallAuditResult],
    summary: BatchAuditSummary,
    output_path: str | Path,
) -> Path:
    """Write structured JSON audit report containing summary and per-call results."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "summary": summary.model_dump(mode="json"),
        "results": [res.model_dump(mode="json") for res in results],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def export_csv_report(
    results: Sequence[CallAuditResult],
    output_path: str | Path,
) -> Path:
    """Write flat CSV audit report (one row per finding, or one status row for clean/skipped calls)."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "call_id",
        "agent_id",
        "status",
        "max_severity",
        "call_recommended_action",
        "turn_count",
        "finding_count",
        "processing_time_ms",
        "rule_id",
        "rule_name",
        "category",
        "finding_severity",
        "speaker",
        "turn_index",
        "evidence",
        "explanation",
        "finding_recommended_action",
        "confidence",
        "error_detail",
    ]

    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for res in results:
            if not res.findings:
                writer.writerow(
                    {
                        "call_id": res.call_id,
                        "agent_id": res.agent_id,
                        "status": res.status.value,
                        "max_severity": res.max_severity.value if res.max_severity else "",
                        "call_recommended_action": res.recommended_action.value,
                        "turn_count": res.turn_count,
                        "finding_count": res.finding_count,
                        "processing_time_ms": res.processing_time_ms,
                        "rule_id": "",
                        "rule_name": "",
                        "category": "",
                        "finding_severity": "",
                        "speaker": "",
                        "turn_index": "",
                        "evidence": "",
                        "explanation": "",
                        "finding_recommended_action": "",
                        "confidence": "",
                        "error_detail": res.error_detail or "",
                    }
                )
            else:
                for finding in res.findings:
                    writer.writerow(
                        {
                            "call_id": res.call_id,
                            "agent_id": res.agent_id,
                            "status": res.status.value,
                            "max_severity": res.max_severity.value if res.max_severity else "",
                            "call_recommended_action": res.recommended_action.value,
                            "turn_count": res.turn_count,
                            "finding_count": res.finding_count,
                            "processing_time_ms": res.processing_time_ms,
                            "rule_id": finding.rule_id,
                            "rule_name": finding.rule_name,
                            "category": finding.category,
                            "finding_severity": finding.severity.value,
                            "speaker": finding.speaker.value,
                            "turn_index": finding.turn_index,
                            "evidence": finding.evidence,
                            "explanation": finding.explanation,
                            "finding_recommended_action": finding.recommended_action.value,
                            "confidence": finding.confidence,
                            "error_detail": res.error_detail or "",
                        }
                    )
    return path


def format_cli_summary(summary: BatchAuditSummary) -> str:
    """Format a concise human-readable audit summary for terminal output."""
    lines = [
        "=== Voice Agent Safety Audit Summary ===",
        f"Total Records      : {summary.total_records}",
        f"Audited Calls      : {summary.audited_count}",
        f"Flagged Calls      : {summary.flagged_calls_count}",
        f"Duplicates Skipped : {summary.duplicate_skipped_count}",
        f"Invalid Inputs     : {summary.invalid_input_count}",
        f"Total Findings     : {summary.total_findings}",
        (
            f"Latency (ms)       : avg={summary.avg_processing_time_ms:.3f} | "
            f"p95={summary.p95_processing_time_ms:.3f} | p99={summary.p99_processing_time_ms:.3f}"
        ),
        f"Severity Breakdown : {summary.severity_counts}",
        f"Action Breakdown   : {summary.action_counts}",
    ]
    if summary.rule_counts:
        lines.append(f"Rule Hits          : {summary.rule_counts}")
    return "\n".join(lines)
