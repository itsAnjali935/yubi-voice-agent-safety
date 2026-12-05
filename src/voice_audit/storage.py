"""Audit persistence backends (SQLite WAL and JSONL) with idempotency guarantees."""

from __future__ import annotations

import json
import sqlite3
import threading
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Sequence

from voice_audit.models import (
    AuditFinding,
    AuditStatus,
    BatchAuditSummary,
    CallAuditResult,
    RecommendedAction,
    Severity,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    val = sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac
    return round(val, 4)


def compute_summary(results: Sequence[CallAuditResult]) -> BatchAuditSummary:
    """Compute aggregate audit statistics from a sequence of CallAuditResult."""
    severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
    action_counts: dict[str, int] = {a.value: 0 for a in RecommendedAction}
    rule_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}

    audited_count = 0
    duplicate_count = 0
    invalid_count = 0
    flagged_calls = 0
    total_findings = 0
    latencies: list[float] = []

    for res in results:
        action_counts[res.recommended_action.value] = (
            action_counts.get(res.recommended_action.value, 0) + 1
        )
        latencies.append(res.processing_time_ms)

        if res.status == AuditStatus.AUDITED:
            audited_count += 1
        elif res.status == AuditStatus.DUPLICATE_SKIPPED:
            duplicate_count += 1
        elif res.status == AuditStatus.INVALID_INPUT:
            invalid_count += 1

        if res.finding_count > 0:
            flagged_calls += 1
        total_findings += res.finding_count

        if res.max_severity is not None:
            severity_counts[res.max_severity.value] = (
                severity_counts.get(res.max_severity.value, 0) + 1
            )

        for finding in res.findings:
            rule_counts[finding.rule_id] = rule_counts.get(finding.rule_id, 0) + 1
            category_counts[finding.category] = (
                category_counts.get(finding.category, 0) + 1
            )

    latencies.sort()
    avg_ms = round(sum(latencies) / len(latencies), 4) if latencies else 0.0

    return BatchAuditSummary(
        total_records=len(results),
        audited_count=audited_count,
        duplicate_skipped_count=duplicate_count,
        invalid_input_count=invalid_count,
        flagged_calls_count=flagged_calls,
        total_findings=total_findings,
        severity_counts=severity_counts,
        action_counts=action_counts,
        rule_counts=rule_counts,
        category_counts=category_counts,
        avg_processing_time_ms=avg_ms,
        p95_processing_time_ms=_percentile(latencies, 95.0),
        p99_processing_time_ms=_percentile(latencies, 99.0),
    )


class AuditStore(ABC):
    """Abstract storage interface for call audit records."""

    @abstractmethod
    def save_results(
        self, results: Sequence[CallAuditResult], *, deduplicate: bool = True
    ) -> list[CallAuditResult]:
        """Persist results and return final records (marking duplicates if skipped)."""

    @abstractmethod
    def get_by_call_id(self, call_id: str) -> CallAuditResult | None:
        """Fetch the most recent audit record for a given call_id."""

    @abstractmethod
    def list_results(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        severity: Severity | None = None,
        status: AuditStatus | None = None,
    ) -> list[CallAuditResult]:
        """List stored audit records with optional filters."""

    @abstractmethod
    def summarize(self) -> BatchAuditSummary:
        """Compute summary metrics over all persisted records."""

    @abstractmethod
    def count(self) -> int:
        """Return total number of stored audit rows."""

    @abstractmethod
    def close(self) -> None:
        """Release underlying storage handles."""


class SQLiteAuditStore(AuditStore):
    """Thread-safe SQLite WAL audit store with idempotent (call_id, content_hash) key."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            if str(self.db_path) != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    max_severity TEXT,
                    recommended_action TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    turn_count INTEGER NOT NULL,
                    processing_time_ms REAL NOT NULL,
                    ruleset_version TEXT NOT NULL,
                    audited_at TEXT NOT NULL,
                    error_detail TEXT,
                    findings_json TEXT NOT NULL,
                    UNIQUE(call_id, content_hash)
                );
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audits_call_id ON audits(call_id);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audits_severity ON audits(max_severity);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audits_status ON audits(status);"
            )
            self._conn.commit()

    @staticmethod
    def _row_to_model(row: sqlite3.Row) -> CallAuditResult:
        findings_raw = json.loads(row["findings_json"])
        findings = [AuditFinding.model_validate(item) for item in findings_raw]
        return CallAuditResult(
            call_id=row["call_id"],
            content_hash=row["content_hash"],
            agent_id=row["agent_id"],
            status=AuditStatus(row["status"]),
            max_severity=Severity(row["max_severity"]) if row["max_severity"] else None,
            recommended_action=RecommendedAction(row["recommended_action"]),
            finding_count=row["finding_count"],
            findings=findings,
            turn_count=row["turn_count"],
            processing_time_ms=row["processing_time_ms"],
            ruleset_version=row["ruleset_version"],
            audited_at=datetime.fromisoformat(row["audited_at"]),
            error_detail=row["error_detail"],
        )

    def save_results(
        self, results: Sequence[CallAuditResult], *, deduplicate: bool = True
    ) -> list[CallAuditResult]:
        if not results:
            return []

        final_results: list[CallAuditResult] = []
        with self._lock:
            cur = self._conn.cursor()
            rows_to_insert: list[tuple[object, ...]] = []
            seen_in_tx: set[tuple[str, str]] = set()

            for res in results:
                key = (res.call_id, res.content_hash)
                if deduplicate and res.status == AuditStatus.AUDITED:
                    if key in seen_in_tx:
                        final_results.append(
                            res.model_copy(
                                update={
                                    "status": AuditStatus.DUPLICATE_SKIPPED,
                                    "finding_count": 0,
                                    "findings": [],
                                    "max_severity": None,
                                    "recommended_action": RecommendedAction.PASS,
                                    "error_detail": "Duplicate (call_id, content_hash) in batch",
                                }
                            )
                        )
                        continue
                    existing = cur.execute(
                        "SELECT 1 FROM audits WHERE call_id = ? AND content_hash = ? LIMIT 1",
                        key,
                    ).fetchone()
                    if existing is not None:
                        final_results.append(
                            res.model_copy(
                                update={
                                    "status": AuditStatus.DUPLICATE_SKIPPED,
                                    "finding_count": 0,
                                    "findings": [],
                                    "max_severity": None,
                                    "recommended_action": RecommendedAction.PASS,
                                    "error_detail": "Duplicate (call_id, content_hash) already persisted",
                                }
                            )
                        )
                        continue

                seen_in_tx.add(key)
                final_results.append(res)
                findings_json = json.dumps(
                    [f.model_dump(mode="json") for f in res.findings],
                    separators=(",", ":"),
                )
                rows_to_insert.append(
                    (
                        res.call_id,
                        res.content_hash,
                        res.agent_id,
                        res.status.value,
                        res.max_severity.value if res.max_severity else None,
                        res.recommended_action.value,
                        res.finding_count,
                        res.turn_count,
                        res.processing_time_ms,
                        res.ruleset_version,
                        res.audited_at.isoformat(),
                        res.error_detail,
                        findings_json,
                    )
                )

            if rows_to_insert:
                cur.executemany(
                    """
                    INSERT OR IGNORE INTO audits (
                        call_id, content_hash, agent_id, status, max_severity,
                        recommended_action, finding_count, turn_count,
                        processing_time_ms, ruleset_version, audited_at,
                        error_detail, findings_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows_to_insert,
                )
                self._conn.commit()
        return final_results

    def get_by_call_id(self, call_id: str) -> CallAuditResult | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audits WHERE call_id = ? ORDER BY id DESC LIMIT 1",
                (call_id,),
            ).fetchone()
            return self._row_to_model(row) if row is not None else None

    def list_results(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        severity: Severity | None = None,
        status: AuditStatus | None = None,
    ) -> list[CallAuditResult]:
        clauses: list[str] = []
        params: list[object] = []
        if severity is not None:
            clauses.append("max_severity = ?")
            params.append(severity.value)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audits {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._row_to_model(r) for r in rows]

    def summarize(self) -> BatchAuditSummary:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audits ORDER BY id ASC").fetchall()
            models = [self._row_to_model(r) for r in rows]
        return compute_summary(models)

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM audits").fetchone()
            return int(row["c"]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class JSONLAuditStore(AuditStore):
    """Append-only JSONL audit store with in-memory idempotency index."""

    def __init__(self, jsonl_path: str | Path) -> None:
        self.jsonl_path = Path(jsonl_path)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._seen_keys: set[tuple[str, str]] = set()
        self._records: list[CallAuditResult] = []
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.jsonl_path.exists():
            return
        with self.jsonl_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                rec = CallAuditResult.model_validate_json(stripped)
                self._records.append(rec)
                self._seen_keys.add((rec.call_id, rec.content_hash))

    def save_results(
        self, results: Sequence[CallAuditResult], *, deduplicate: bool = True
    ) -> list[CallAuditResult]:
        if not results:
            return []
        final_results: list[CallAuditResult] = []
        with self._lock:
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                for res in results:
                    key = (res.call_id, res.content_hash)
                    if deduplicate and res.status == AuditStatus.AUDITED and key in self._seen_keys:
                        final_results.append(
                            res.model_copy(
                                update={
                                    "status": AuditStatus.DUPLICATE_SKIPPED,
                                    "finding_count": 0,
                                    "findings": [],
                                    "max_severity": None,
                                    "recommended_action": RecommendedAction.PASS,
                                    "error_detail": "Duplicate (call_id, content_hash) already persisted",
                                }
                            )
                        )
                        continue
                    self._seen_keys.add(key)
                    self._records.append(res)
                    final_results.append(res)
                    fh.write(res.model_dump_json() + "\n")
        return final_results

    def get_by_call_id(self, call_id: str) -> CallAuditResult | None:
        with self._lock:
            for rec in reversed(self._records):
                if rec.call_id == call_id:
                    return rec
        return None

    def list_results(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        severity: Severity | None = None,
        status: AuditStatus | None = None,
    ) -> list[CallAuditResult]:
        with self._lock:
            filtered = [
                rec
                for rec in reversed(self._records)
                if (severity is None or rec.max_severity == severity)
                and (status is None or rec.status == status)
            ]
            return filtered[offset : offset + limit]

    def summarize(self) -> BatchAuditSummary:
        with self._lock:
            return compute_summary(self._records)

    def count(self) -> int:
        with self._lock:
            return len(self._records)

    def close(self) -> None:
        return None
