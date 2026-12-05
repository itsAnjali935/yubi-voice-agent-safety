"""Command-line interface for voice-agent safety auditing and reporting."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from voice_audit.benchmark import generate_synthetic_transcripts, run_benchmark
from voice_audit.config import AuditConfig, DEFAULT_DB_PATH, DEFAULT_RULES_PATH, configure_logging
from voice_audit.processor import AuditProcessor
from voice_audit.reporting import export_csv_report, export_json_report, format_cli_summary
from voice_audit.rules import RuleEngine, load_ruleset
from voice_audit.storage import JSONLAuditStore, SQLiteAuditStore, compute_summary


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="voice-audit",
        description="AI Voice Agent Safety & Invariant Verification CLI",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity level",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # run-e2e
    p_e2e = sub.add_parser(
        "run-e2e",
        help="Run end-to-end sample audit, persist to SQLite, and export JSON/CSV reports.",
    )
    p_e2e.add_argument("--input", default="data/sample_transcripts.jsonl", help="Input JSONL file")
    p_e2e.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Rules YAML/JSON path")
    p_e2e.add_argument("--output-dir", default="outputs", help="Directory for DB and reports")
    p_e2e.add_argument("--workers", type=int, default=1, help="Worker processes")

    # audit
    p_audit = sub.add_parser("audit", help="Audit a JSONL transcript file into storage.")
    p_audit.add_argument("--input", required=True, help="Input JSONL file")
    p_audit.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Rules YAML/JSON path")
    p_audit.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path")
    p_audit.add_argument("--jsonl-store", default=None, help="Optional JSONL store path instead of SQLite")
    p_audit.add_argument("--workers", type=int, default=1, help="Worker processes")
    p_audit.add_argument("--json-out", default=None, help="Optional JSON report output path")
    p_audit.add_argument("--csv-out", default=None, help="Optional CSV report output path")

    # report
    p_rep = sub.add_parser("report", help="Generate summary and reports from existing audit store.")
    p_rep.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path")
    p_rep.add_argument("--json-out", default="outputs/audit_report.json", help="JSON output path")
    p_rep.add_argument("--csv-out", default="outputs/audit_report.csv", help="CSV output path")

    # benchmark
    p_bench = sub.add_parser("benchmark", help="Run reproducible latency and throughput benchmarks.")
    p_bench.add_argument("--calls", type=int, default=5000, help="Number of synthetic calls")
    p_bench.add_argument("--workers", type=int, default=1, help="Worker processes")
    p_bench.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Rules YAML/JSON path")
    p_bench.add_argument("--persist-db", default=None, help="Optional SQLite DB path during benchmark")
    p_bench.add_argument("--output", default="outputs/benchmark_report.json", help="Benchmark JSON path")

    # validate-rules
    p_val = sub.add_parser("validate-rules", help="Validate a rules YAML/JSON file.")
    p_val.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Rules YAML/JSON path")

    # generate-sample
    p_gen = sub.add_parser("generate-sample", help="Generate synthetic JSONL transcript dataset.")
    p_gen.add_argument("--calls", type=int, default=100, help="Number of calls to generate")
    p_gen.add_argument("--output", default="outputs/synthetic_sample.jsonl", help="Output JSONL path")
    p_gen.add_argument("--seed", type=int, default=42, help="Random seed")

    # serve
    p_srv = sub.add_parser("serve", help="Start the FastAPI REST server.")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host")
    p_srv.add_argument("--port", type=int, default=8000, help="Bind port")
    p_srv.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Rules YAML/JSON path")
    p_srv.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.log_level)

    if args.command == "run-e2e":
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        db_path = out_dir / "audit_store.db"
        if db_path.exists():
            db_path.unlink()

        ruleset = load_ruleset(args.rules)
        engine = RuleEngine(ruleset)
        store = SQLiteAuditStore(db_path)
        try:
            config = AuditConfig(
                rules_path=Path(args.rules),
                db_path=db_path,
                workers=args.workers,
            )
            processor = AuditProcessor(engine=engine, store=store, config=config)
            results = processor.audit_jsonl_file(args.input, workers=args.workers, persist=True)
            summary = compute_summary(results)
            json_path = export_json_report(results, summary, out_dir / "audit_report.json")
            csv_path = export_csv_report(results, out_dir / "audit_report.csv")
            print(format_cli_summary(summary))
            print(f"\nArtifacts generated:\n- SQLite DB : {db_path}\n- JSON      : {json_path}\n- CSV       : {csv_path}")
        finally:
            store.close()
        return 0

    if args.command == "audit":
        ruleset = load_ruleset(args.rules)
        engine = RuleEngine(ruleset)
        store = (
            JSONLAuditStore(args.jsonl_store)
            if args.jsonl_store
            else SQLiteAuditStore(args.db)
        )
        try:
            config = AuditConfig(
                rules_path=Path(args.rules),
                db_path=Path(args.db),
                workers=args.workers,
            )
            processor = AuditProcessor(engine=engine, store=store, config=config)
            results = processor.audit_jsonl_file(args.input, workers=args.workers, persist=True)
            summary = compute_summary(results)
            print(format_cli_summary(summary))
            if args.json_out:
                export_json_report(results, summary, args.json_out)
            if args.csv_out:
                export_csv_report(results, args.csv_out)
        finally:
            store.close()
        return 0

    if args.command == "report":
        store = SQLiteAuditStore(args.db)
        try:
            results = store.list_results(limit=100_000, offset=0)
            summary = store.summarize()
            export_json_report(results, summary, args.json_out)
            export_csv_report(results, args.csv_out)
            print(format_cli_summary(summary))
        finally:
            store.close()
        return 0

    if args.command == "benchmark":
        report = run_benchmark(
            calls=args.calls,
            workers=args.workers,
            rules_path=args.rules,
            persist_db=args.persist_db,
            output_path=args.output,
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "validate-rules":
        ruleset = load_ruleset(args.rules)
        engine = RuleEngine(ruleset)
        print(
            f"Valid ruleset v{ruleset.ruleset_version}: "
            f"{len(ruleset.rules)} total rules, {len(engine.compiled_rules)} enabled."
        )
        return 0

    if args.command == "generate-sample":
        records = generate_synthetic_transcripts(args.calls, seed=args.seed)
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec) + "\n")
        print(f"Wrote {len(records)} synthetic transcripts to {out}")
        return 0

    if args.command == "serve":
        import uvicorn
        from voice_audit.api import create_app

        app = create_app(rules_path=args.rules, db_path=args.db)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
