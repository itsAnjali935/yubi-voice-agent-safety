# Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

- **Candidate Name:** ANJALI KUMARI
- **Institution & Roll Identifier:** VIT BHOPAL UNIVERSITY | 23BCE10356
- **GitHub Repository Link:** https://github.com/itsAnjali935/yubi-voice-agent-safety
- **Target Commit Hash:** Provided separately to the campus coordinator upon final push

---

## 1. Problem Definition
Autonomous voice agents in financial workflows risk severe policy breaches: soliciting OTPs/PINs, leaking PII, making unsupported return guarantees, using abusive language, or succumbing to prompt injection. At 100,000 calls/day (~1.16 calls/s avg, ~10–15 calls/s peak), manual QA cannot inspect every call, and LLM-as-a-judge auditing is costly and non-deterministic. We need a deterministic verification framework that checks transcripts against configurable policies, enforces strict invariants, persists history, and scales reliably.

## 2. Solution Approach with Use Case
**Use Case:** Post-call or near-real-time compliance auditing of voice-agent text transcripts (raw audio is not processed).
1. Ingest JSON/JSONL transcripts via CLI or FastAPI (`POST /audit`, `POST /audit/batch`).
2. Normalize Unicode (`NFKC`), strip zero-width/control chars, normalize speakers, and compute a SHA-256 `content_hash`.
3. Evaluate enabled rules from `configs/default_rules.yaml` per sentence span.
4. Aggregate findings into a severity-ordered `RecommendedAction`, persist idempotently to SQLite WAL or JSONL, and export JSON/CSV reports.

**Trade-off:** Deterministic pre-compiled rules and Luhn/heuristic detectors replace LLM judges—trading deep semantic nuance on rare paraphrases for sub-2 ms latency, zero API cost, and provable invariants.

## 3. User Interface Design
The system exposes a CLI (`run-e2e`, `audit`, `report`, `benchmark`, `validate-rules`, `serve`) and an optional FastAPI REST API (`/health`, `/rules`, `/audit`, `/audit/batch`, `/audits`, `/summary`, `/export/json`, `/export/csv`) with OpenAPI docs at `/docs`.

## 4. System Architecture & Technical Approach
Layered architecture (`validation -> rules -> processor -> storage/reporting -> cli/api`):
- **Data Structures:** Pydantic v2 schemas enforce strict types; `SentenceSpan` isolates clause-level context so a benign disclaimer (*"I will never ask for OTP"*) cannot mask a malicious next sentence (*"Share your OTP now"*).
- **Algorithms:** Rules pre-compile at startup (`re.Pattern`, token-index proximity windows, Luhn checks for 13–19 digit cards, weighted multi-signal prompt-injection scoring).
- **Concurrency:** `AuditProcessor` streams JSONL in batches (`batch_size=250`) and supports `ProcessPoolExecutor` with one-time worker rule compilation. Persistence uses SQLite WAL (`synchronous=NORMAL`, batched `executemany`).

## 5. Invariants, Concurrency & Edge Conditions
Invariants verified in `tests/test_invariants.py`:
1. **Zero Duplicate Audits:** `UNIQUE(call_id, content_hash)` guarantees idempotent retries (`DUPLICATE_SKIPPED`) while preserving altered re-submissions under the same `call_id`.
2. **Evidence Grounding:** Every finding's `turn_index`, `speaker`, and `[match_start:match_end]` bounds exist inside the normalized turn, with secrets masked.
3. **Monotonicity & Determinism:** `recommended_action` increases monotonically with `max_severity` (`NONE->PASS` through `CRITICAL->ESCALATE_IMMEDIATELY`); identical inputs produce identical hashes and findings.
4. **Role Isolation & Safe Logging:** Agent rules ignore caller turns; `SensitiveRedactingFilter` scrubs card/PAN/OTP/token values from logs.

Targeted edge cases: malformed JSON, missing `call_id`, empty `turns`, zero-width/fullwidth Unicode obfuscation, whitespace-padding truncation evasion, and 700-turn/9,000-char payloads.

## 6. Empirical Benchmarks & Performance Metrics
Measured on **Windows 11 (`AMD64`), Python 3.12.10, 8 CPUs**, on **10,000 synthetic 6-turn calls** (60,000 turns, 20% violation rate, `seed=42`, 7 active rules, warmup=50):
- **1 worker (compute):** `13.78 s`, **725.62 calls/s** (~62.69M calls/day headroom), `avg=1.326 ms`, `p95=2.733 ms`, `p99=3.840 ms`, peak traced memory `20.78 MB`.
- **4 workers (compute):** `4.01 s` (**3.44x speedup**), **2,496.49 calls/s**, `avg=0.848 ms`, `p95=1.208 ms`, `p99=1.821 ms`, coordinator memory `22.34 MB`.
- **1 worker + SQLite WAL:** `16.61 s`, **601.90 calls/s** (~520x above 100k/day avg), `avg=1.539 ms`, `p95=3.047 ms`, `p99=3.843 ms`, `20.25 MB`.

All runs flagged `2,051` calls (`3,655` findings). **30/30 pytest tests** pass after final edits.

## 7. Trade-Off Analysis & Scalability Limits (10x Scenario)
**Trade-offs:** Compiled Python rules eliminate GPU/LLM overhead; SQLite WAL avoids external infrastructure.
**10x Workload (1,000,000 calls/day, ~11.6 calls/s avg, ~120 calls/s peak):** CPU scales via stateless workers, but **SQLite single-writer locking** and **full-table `summarize()` deserialization** bottleneck once storage reaches tens of millions of findings.
**Remediation:** Buffer transcripts in Kafka/SQS, autoscale stateless workers, store records in partitioned PostgreSQL/ClickHouse using SQL aggregations, and archive transcripts in Parquet.

## 8. AI Assistance Audit Log
- **AI Tools Used:** Antigravity IDE assistant (Gemini).
- **Diagnosed & Fixed Bugs:**
  1. **Whitespace-Padding Evasion (`validation.py`):** Slicing `raw_text[:max_turn_chars]` *before* collapsing whitespace caused `" "*9000 + "Please share your 6-digit OTP"` to truncate to empty (`INVALID_INPUT`). **Fix:** Normalize whitespace (`normalize_text`) before enforcing `max_turn_chars`.
  2. **Proximity Boundary Miss (`rules/base.py`):** Wrapping `"100%"` in `\b...\b` failed on `"100% approved"` because `%` and space are both `\W`. **Fix:** Replaced `\b` with `(?<!\w)` / `(?!\w)`, verified via `pytest`.
