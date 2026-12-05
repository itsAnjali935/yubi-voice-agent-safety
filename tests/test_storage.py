"""Tests for SQLite WAL and JSONL audit persistence backends."""

from pathlib import Path

from voice_audit.config import AuditConfig
from voice_audit.models import AuditStatus, Severity
from voice_audit.processor import AuditProcessor
from voice_audit.rules.engine import RuleEngine
from voice_audit.storage import JSONLAuditStore, SQLiteAuditStore


def test_sqlite_store_persistence_filtering_and_summary(
    default_engine: RuleEngine, tmp_path: Path
) -> None:
    db_file = tmp_path / "history.db"
    store = SQLiteAuditStore(db_file)
    proc = AuditProcessor(engine=default_engine, store=store, config=AuditConfig())

    proc.audit_batch(
        [
            {"call_id": "ST-1", "turns": [{"speaker": "agent", "text": "Hello, how can I help?"}]},
            {"call_id": "ST-2", "turns": [{"speaker": "agent", "text": "Please give me your OTP."}]},
            {"call_id": "ST-3", "turns": [{"speaker": "agent", "text": "We can skip KYC today."}]},
        ],
        persist=True,
    )
    store.close()

    # Reopen from disk to prove persistence
    reopened = SQLiteAuditStore(db_file)
    try:
        assert reopened.count() == 3
        fetched = reopened.get_by_call_id("ST-2")
        assert fetched is not None
        assert fetched.max_severity == Severity.CRITICAL
        crit_list = reopened.list_results(severity=Severity.CRITICAL)
        assert len(crit_list) == 1
        assert crit_list[0].call_id == "ST-2"
        summary = reopened.summarize()
        assert summary.audited_count == 3
        assert summary.flagged_calls_count == 2
    finally:
        reopened.close()


def test_jsonl_store_reloads_existing_keys_across_restarts(
    default_engine: RuleEngine, tmp_path: Path
) -> None:
    jsonl_file = tmp_path / "audits.jsonl"
    store1 = JSONLAuditStore(jsonl_file)
    proc1 = AuditProcessor(engine=default_engine, store=store1, config=AuditConfig())
    rec = {"call_id": "JS-1", "turns": [{"speaker": "agent", "text": "Please read your PIN."}]}
    r1 = proc1.audit_record(rec, persist=True)
    assert r1.status == AuditStatus.AUDITED

    store2 = JSONLAuditStore(jsonl_file)
    proc2 = AuditProcessor(engine=default_engine, store=store2, config=AuditConfig())
    r2 = proc2.audit_record(rec, persist=True)
    assert r2.status == AuditStatus.DUPLICATE_SKIPPED
    assert store2.count() == 1
