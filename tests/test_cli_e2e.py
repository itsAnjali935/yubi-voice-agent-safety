"""End-to-end CLI and multiprocessing parity tests."""

import json
from pathlib import Path

from voice_audit.benchmark import generate_synthetic_transcripts, run_benchmark
from voice_audit.cli import main
from voice_audit.config import AuditConfig
from voice_audit.processor import AuditProcessor
from voice_audit.rules import RuleEngine


def test_cli_run_e2e_and_validate_rules(tmp_path: Path) -> None:
    rc_val = main(["validate-rules", "--rules", "configs/default_rules.yaml"])
    assert rc_val == 0

    out_dir = tmp_path / "e2e_outputs"
    rc_e2e = main(
        [
            "run-e2e",
            "--input",
            "data/sample_transcripts.jsonl",
            "--rules",
            "configs/default_rules.yaml",
            "--output-dir",
            str(out_dir),
        ]
    )
    assert rc_e2e == 0
    assert (out_dir / "audit_store.db").exists()
    assert (out_dir / "audit_report.json").exists()
    assert (out_dir / "audit_report.csv").exists()

    report = json.loads((out_dir / "audit_report.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_records"] == 11
    assert report["summary"]["duplicate_skipped_count"] == 1
    assert report["summary"]["invalid_input_count"] == 1
    assert report["summary"]["flagged_calls_count"] >= 6


def test_multiprocess_worker_parity_with_sequential(default_engine: RuleEngine) -> None:
    corpus = generate_synthetic_transcripts(80, seed=7, violation_rate=0.3)
    seq_proc = AuditProcessor(engine=default_engine, store=None, config=AuditConfig(workers=1, batch_size=25))
    mp_proc = AuditProcessor(engine=default_engine, store=None, config=AuditConfig(workers=2, batch_size=25))

    seq_res = seq_proc.audit_batch(corpus, workers=1, persist=False)
    mp_res = mp_proc.audit_batch(corpus, workers=2, persist=False)

    assert [(r.call_id, r.content_hash, r.finding_count, r.max_severity) for r in seq_res] == [
        (r.call_id, r.content_hash, r.finding_count, r.max_severity) for r in mp_res
    ]


def test_benchmark_runner_produces_metrics(tmp_path: Path) -> None:
    out = tmp_path / "bench.json"
    report = run_benchmark(calls=200, workers=1, output_path=out)
    assert out.exists()
    assert report["parameters"]["calls"] == 200
    assert report["metrics"]["throughput_calls_per_sec"] > 0
    assert report["metrics"]["projected_calls_per_day"] > 0
