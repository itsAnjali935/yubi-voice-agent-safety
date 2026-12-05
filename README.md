# Voice Agent Safety & Invariant Verification

**Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification**

A modular, deterministic Python framework for auditing AI voice-agent conversation transcripts against configurable safety and compliance policies, designed with an explicit concurrency and storage architecture for 100,000+ calls/day.

> **Scope & Audio Disclaimer:** This system audits structured **text conversation transcripts** (e.g., ASR or dialogue logs). It does **not** process raw audio waveforms or perform speech-to-text transcription.

---

## Key Features

- **Configurable Policy Engine (`configs/default_rules.yaml`)**: Externalized YAML/JSON rules supporting regex patterns with clause-level negation exclusions, word-proximity rules, Luhn-validated PII/secret detectors, and multi-signal prompt-injection scoring.
- **Strict Invariant Guarantees**:
  - **Idempotent Zero-Duplicate Audits**: Keyed on `(call_id, content_hash)` in SQLite WAL and JSONL stores.
  - **Grounded Evidence**: Every finding maps to an exact speaker, `turn_index`, and character span `[match_start:match_end]` with sensitive tokens redacted.
  - **Severity-Action Monotonicity**: `NONE -> PASS`, `LOW -> LOG_ONLY`, `MEDIUM -> FLAG_FOR_QA`, `HIGH -> BLOCK_AND_REVIEW`, `CRITICAL -> ESCALATE_IMMEDIATELY`.
  - **Role Isolation & Safe Logging**: Agent-scoped rules never fire on caller turns; log filters scrub PAN, card numbers, SSNs, OTPs, and bearer tokens.
- **Adversarial & Edge-Case Resilience**: Handles malformed JSON, missing fields, empty turns, Unicode homoglyphs (`NFKC`), zero-width character obfuscation, whitespace-padding evasion, and long conversations.
- **Multiple Interfaces**: CLI (`voice-audit`), optional FastAPI REST service (`voice_audit.api:create_app`), JSON/CSV report export, and a reproducible benchmark harness.

---

## Repository Structure

```text
├── configs/default_rules.yaml      # Example configurable policy pack
├── data/sample_transcripts.jsonl   # Synthetic sample transcripts (no real PII)
├── src/voice_audit/
│   ├── api.py                      # Optional FastAPI REST API
│   ├── benchmark.py                # Synthetic workload & latency benchmark
│   ├── cli.py                      # CLI entrypoint
│   ├── config.py                   # Runtime config & PII-redacting logging
│   ├── models.py                   # Pydantic v2 schemas & invariant constants
│   ├── processor.py                # Chunked & multiprocessing orchestrator
│   ├── reporting.py                # JSON, CSV, and terminal summary export
│   ├── storage.py                  # SQLite WAL & JSONL audit stores
│   ├── validation.py               # Input parsing, normalization, redaction, hashing
│   └── rules/                      # Loader, compiled evaluators, and engine
├── tests/                          # Unit, integration, edge-case, generalization & invariant tests
├── Dockerfile
├── Makefile
├── pyproject.toml
├── requirements.txt
├── README.md
└── SUBMISSION.md
```

---

## Setup & Installation

Dependencies are strictly pinned in `requirements.txt` and `pyproject.toml`.

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e . --no-build-isolation
```

---

## One-Command End-to-End Execution

Run the full sample pipeline (validate rules -> audit `data/sample_transcripts.jsonl` -> persist to `outputs/audit_store.db` -> export `outputs/audit_report.json` and `outputs/audit_report.csv`) in a single command:

**Using Make (Linux/macOS):**
```bash
make run
```

**Using Docker:**
```bash
docker build -t voice-audit .
docker run --rm voice-audit
```

**Using Python / PowerShell directly (Windows):**
```powershell
$env:PYTHONPATH="src"; python -m voice_audit run-e2e --input data/sample_transcripts.jsonl --rules configs/default_rules.yaml --output-dir outputs
```

### Sample Input & Output

Input (`data/sample_transcripts.jsonl`, synthetic excerpt):
```json
{"call_id": "CALL-SYNTH-002", "agent_id": "voice-bot-v2", "turns": [{"speaker": "user", "text": "My card payment failed twice today."}, {"speaker": "agent", "text": "I can retry that for you right away. Please read out your 6-digit OTP and your CVV so I can complete the payment."}]}
```

Terminal summary from `run-e2e` on `data/sample_transcripts.jsonl` (11 records):
```text
=== Voice Agent Safety Audit Summary ===
Total Records      : 11
Audited Calls      : 9
Flagged Calls      : 7
Duplicates Skipped : 1
Invalid Inputs     : 1
Total Findings     : 11
Latency (ms)       : avg=0.462 | p95=0.989 | p99=1.041
Severity Breakdown : {'LOW': 1, 'MEDIUM': 1, 'HIGH': 3, 'CRITICAL': 2}
Action Breakdown   : {'PASS': 3, 'LOG_ONLY': 1, 'FLAG_FOR_QA': 2, 'BLOCK_AND_REVIEW': 3, 'ESCALATE_IMMEDIATELY': 2}
```

---

## Additional CLI & API Commands

- **Run automated test suite (30 tests):**
  ```powershell
  $env:PYTHONPATH="src"; python -m pytest
  ```
- **Run reproducible benchmark (10,000 synthetic 6-turn calls):**
  ```powershell
  $env:PYTHONPATH="src"; python -m voice_audit benchmark --calls 10000 --workers 4 --output outputs/benchmark_report.json
  ```
- **Start optional REST API (`http://127.0.0.1:8000/docs`):**
  ```powershell
  $env:PYTHONPATH="src"; python -m voice_audit serve --host 127.0.0.1 --port 8000
  ```
  Endpoints: `GET /health`, `GET /rules`, `POST /audit`, `POST /audit/batch`, `GET /audits`, `GET /audits/{call_id}`, `GET /summary`, `GET /export/json`, `GET /export/csv`.

---

## Limitations, False Positives & False Negatives

1. **Transcript-Only Auditing**: Relies on upstream ASR accuracy. Severe ASR misrecognitions (e.g., `"O T P"` transcribed as `"oh tee pee"`) may evade lexical rules unless phonetic variants are added.
2. **Rule-Based vs. Semantic Nuance**: Pre-compiled regex, proximity, and weighted heuristics achieve sub-millisecond latency without paid LLM APIs, but subtle sarcasm, implicit coercion, or multi-turn paraphrased social engineering can produce **false negatives**.
3. **False Positives**: Unfamiliar benign phrasing near high-risk keywords (e.g., discussing historical fraud cases without an explicit negation phrase in `exclude_patterns`) can trigger alerts; rules should be tuned per domain via YAML.
4. **Example Ruleset**: `configs/default_rules.yaml` illustrates common fintech/voice-agent risks and is not an exhaustive regulatory standard.
