"""Transcript audit processing pipeline with batching and multiprocessing support."""

from __future__ import annotations

import logging
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Iterable, Iterator

from voice_audit.config import AuditConfig
from voice_audit.models import (
    AuditFinding,
    AuditStatus,
    CallAuditResult,
    RecommendedAction,
    RulesetConfig,
    SEVERITY_RANK,
    Severity,
    action_for_severity,
)
from voice_audit.rules.engine import RuleEngine
from voice_audit.storage import AuditStore
from voice_audit.validation import fallback_hash, parse_transcript_record

logger = logging.getLogger("voice_audit.processor")

_WORKER_ENGINE: RuleEngine | None = None
_WORKER_MAX_TURNS: int = 500
_WORKER_MAX_CHARS: int = 8000


def _init_worker(ruleset_dict: dict[str, Any], max_turns: int, max_chars: int) -> None:
    """Initialize pre-compiled RuleEngine once per worker process."""
    global _WORKER_ENGINE, _WORKER_MAX_TURNS, _WORKER_MAX_CHARS
    ruleset = RulesetConfig.model_validate(ruleset_dict)
    _WORKER_ENGINE = RuleEngine(ruleset)
    _WORKER_MAX_TURNS = max_turns
    _WORKER_MAX_CHARS = max_chars


def _evaluate_raw_in_worker(raw_item: dict[str, Any] | str) -> CallAuditResult:
    """Evaluate a single raw transcript inside a worker process."""
    assert _WORKER_ENGINE is not None
    return evaluate_single_record(
        raw_item,
        _WORKER_ENGINE,
        max_turns_per_call=_WORKER_MAX_TURNS,
        max_turn_chars=_WORKER_MAX_CHARS,
    )


def _max_severity(findings: list[AuditFinding]) -> Severity | None:
    if not findings:
        return None
    return max((f.severity for f in findings), key=lambda s: SEVERITY_RANK[s])


def evaluate_single_record(
    raw: dict[str, Any] | str,
    engine: RuleEngine,
    *,
    max_turns_per_call: int = 500,
    max_turn_chars: int = 8000,
) -> CallAuditResult:
    """Validate and audit a single transcript record without persistence."""
    start_ns = time.perf_counter_ns()
    transcript, error_detail, fallback_id = parse_transcript_record(
        raw,
        max_turns_per_call=max_turns_per_call,
        max_turn_chars=max_turn_chars,
    )
    if transcript is None:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return CallAuditResult(
            call_id=fallback_id,
            content_hash=fallback_hash(raw),
            agent_id="unknown-agent",
            status=AuditStatus.INVALID_INPUT,
            max_severity=None,
            recommended_action=RecommendedAction.FLAG_FOR_QA,
            finding_count=0,
            findings=[],
            turn_count=0,
            processing_time_ms=round(elapsed_ms, 4),
            ruleset_version=engine.ruleset_version,
            error_detail=error_detail,
        )

    findings = engine.evaluate(transcript)
    max_sev = _max_severity(findings)
    action = action_for_severity(max_sev)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

    return CallAuditResult(
        call_id=transcript.call_id,
        content_hash=transcript.content_hash,
        agent_id=transcript.agent_id,
        status=AuditStatus.AUDITED,
        max_severity=max_sev,
        recommended_action=action,
        finding_count=len(findings),
        findings=findings,
        turn_count=len(transcript.turns),
        processing_time_ms=round(elapsed_ms, 4),
        ruleset_version=engine.ruleset_version,
        error_detail="Truncated to configured max turn/char limits"
        if transcript.truncated
        else None,
    )


def _chunked(iterable: Iterable[Any], size: int) -> Iterator[list[Any]]:
    chunk: list[Any] = []
    for item in iterable:
        chunk.append(item)
        if len(chunk) >= size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


class AuditProcessor:
    """High-throughput orchestrator for transcript validation, rule auditing, and storage."""

    def __init__(
        self,
        engine: RuleEngine,
        store: AuditStore | None = None,
        config: AuditConfig | None = None,
    ) -> None:
        self.engine = engine
        self.store = store
        self.config = config or AuditConfig()

    def audit_record(
        self, raw: dict[str, Any] | str, *, persist: bool = True
    ) -> CallAuditResult:
        """Audit a single transcript and optionally persist to the configured store."""
        result = evaluate_single_record(
            raw,
            self.engine,
            max_turns_per_call=self.config.max_turns_per_call,
            max_turn_chars=self.config.max_turn_chars,
        )
        if persist and self.store is not None:
            saved = self.store.save_results([result], deduplicate=self.config.deduplicate)
            result = saved[0]
        return result

    def audit_batch(
        self,
        records: Iterable[dict[str, Any] | str],
        *,
        workers: int | None = None,
        persist: bool = True,
    ) -> list[CallAuditResult]:
        """Audit an iterable of transcripts using chunked sequential or multi-process workers."""
        worker_count = workers if workers is not None else self.config.workers
        all_results: list[CallAuditResult] = []
        seen_batch_keys: set[tuple[str, str]] = set()

        if worker_count <= 1:
            for chunk in _chunked(records, self.config.batch_size):
                chunk_results = [
                    evaluate_single_record(
                        item,
                        self.engine,
                        max_turns_per_call=self.config.max_turns_per_call,
                        max_turn_chars=self.config.max_turn_chars,
                    )
                    for item in chunk
                ]
                chunk_results = self._finalize_chunk(
                    chunk_results, seen_batch_keys, persist=persist
                )
                all_results.extend(chunk_results)
        else:
            ruleset_dict = self.engine.ruleset.model_dump(mode="json")
            with ProcessPoolExecutor(
                max_workers=worker_count,
                initializer=_init_worker,
                initargs=(
                    ruleset_dict,
                    self.config.max_turns_per_call,
                    self.config.max_turn_chars,
                ),
            ) as pool:
                for chunk in _chunked(records, self.config.batch_size):
                    chunksize = max(1, len(chunk) // (worker_count * 2) or 1)
                    chunk_results = list(
                        pool.map(_evaluate_raw_in_worker, chunk, chunksize=chunksize)
                    )
                    chunk_results = self._finalize_chunk(
                        chunk_results, seen_batch_keys, persist=persist
                    )
                    all_results.extend(chunk_results)

        return all_results

    def _finalize_chunk(
        self,
        chunk_results: list[CallAuditResult],
        seen_batch_keys: set[tuple[str, str]],
        *,
        persist: bool,
    ) -> list[CallAuditResult]:
        if persist and self.store is not None:
            return self.store.save_results(
                chunk_results, deduplicate=self.config.deduplicate
            )

        if not self.config.deduplicate:
            return chunk_results

        deduped: list[CallAuditResult] = []
        for res in chunk_results:
            key = (res.call_id, res.content_hash)
            if res.status == AuditStatus.AUDITED and key in seen_batch_keys:
                deduped.append(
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
            else:
                seen_batch_keys.add(key)
                deduped.append(res)
        return deduped

    def audit_jsonl_file(
        self,
        input_path: str | Path,
        *,
        workers: int | None = None,
        persist: bool = True,
    ) -> list[CallAuditResult]:
        """Stream and audit transcripts from a JSONL file."""
        path = Path(input_path)
        if not path.exists():
            raise FileNotFoundError(f"Transcript input file not found: {path}")

        def _line_iter() -> Iterator[str]:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        yield line

        results = self.audit_batch(_line_iter(), workers=workers, persist=persist)
        logger.info(
            "Completed audit of %s: records=%d",
            path.name,
            len(results),
        )
        return results
