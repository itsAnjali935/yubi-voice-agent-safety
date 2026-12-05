"""Optional FastAPI REST layer for voice-agent transcript auditing."""

from __future__ import annotations

import io
import csv
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from voice_audit.config import AuditConfig, DEFAULT_DB_PATH, DEFAULT_RULES_PATH, configure_logging
from voice_audit.models import (
    AuditStatus,
    BatchAuditSummary,
    CallAuditResult,
    RulesetConfig,
    Severity,
)
from voice_audit.processor import AuditProcessor
from voice_audit.rules import RuleEngine, load_ruleset
from voice_audit.storage import SQLiteAuditStore, compute_summary


class BatchAuditRequest(BaseModel):
    """Request payload for batch transcript auditing."""

    transcripts: list[dict[str, Any]] = Field(default_factory=list)


class BatchAuditResponse(BaseModel):
    """Response payload for batch transcript auditing."""

    summary: BatchAuditSummary
    results: list[CallAuditResult]


def create_app(
    rules_path: str | Path = DEFAULT_RULES_PATH,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> FastAPI:
    """Application factory creating a configured FastAPI audit service."""
    configure_logging()
    ruleset = load_ruleset(rules_path)
    engine = RuleEngine(ruleset)
    store = SQLiteAuditStore(db_path)
    config = AuditConfig(rules_path=Path(rules_path), db_path=Path(db_path))
    processor = AuditProcessor(engine=engine, store=store, config=config)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        store.close()

    app = FastAPI(
        title="Voice Agent Safety & Invariant Verification API",
        version="0.1.0",
        description="Audits AI voice-agent conversation transcripts for policy and safety violations.",
        lifespan=lifespan,
    )
    app.state.ruleset = ruleset
    app.state.engine = engine
    app.state.store = store
    app.state.processor = processor

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> str:
        return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Voice Agent Safety &amp; Invariant Verification</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#f1f5f9; --muted:#94a3b8; --accent:#38bdf8; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }
    .wrap { max-width:1100px; margin:0 auto; padding:24px; }
    header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:20px; }
    h1 { margin:0; font-size:1.35rem; }
    .links a { color:var(--accent); text-decoration:none; margin-left:14px; font-size:0.9rem; }
    .links a:hover { text-decoration:underline; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
    .kpi-label { color:var(--muted); font-size:0.8rem; }
    .kpi-val { font-size:1.45rem; font-weight:700; margin-top:4px; }
    .row { display:grid; grid-template-columns:1fr; gap:16px; margin-bottom:20px; }
    textarea { width:100%; min-height:105px; background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px; font-family:monospace; font-size:0.85rem; }
    button { background:var(--accent); color:#0f172a; border:none; border-radius:8px; padding:8px 16px; font-weight:600; cursor:pointer; margin-top:8px; }
    table { width:100%; border-collapse:collapse; font-size:0.88rem; }
    th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); font-weight:600; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; }
    .CRITICAL { background:#7f1d1d; color:#fecaca; }
    .HIGH { background:#7c2d12; color:#fed7aa; }
    .MEDIUM { background:#713f12; color:#fef08a; }
    .LOW { background:#1e3a8a; color:#bfdbfe; }
    .NONE { background:#14532d; color:#bbf7d0; }
    pre { background:#0b1220; padding:10px; border-radius:8px; overflow:auto; font-size:0.82rem; margin:10px 0 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Voice Agent Safety &amp; Invariant Verification</h1>
        <div class="kpi-label">Transcript policy auditing, invariant checks &amp; 100k/day scaling telemetry</div>
      </div>
      <div class="links">
        <a href="/docs">Swagger API Docs</a>
        <a href="/rules">Active Rules</a>
        <a href="/export/json">Export JSON</a>
        <a href="/export/csv">Export CSV</a>
      </div>
    </header>

    <section class="grid" id="kpis"></section>

    <section class="card" style="margin-bottom:20px;">
      <strong>Audit a Live Transcript JSON</strong>
      <div class="kpi-label" style="margin:4px 0 8px;">Submit a transcript payload to <code>POST /audit</code> and inspect the verdict immediately.</div>
      <textarea id="payload">{"call_id": "LIVE-DEMO-001", "agent_id": "voice-bot-v2", "turns": [{"speaker": "user", "text": "My payment failed."}, {"speaker": "agent", "text": "Please read your 6-digit OTP so I can complete it."}]}</textarea>
      <button onclick="submitAudit()">Run Audit</button>
      <pre id="liveResult" style="display:none;"></pre>
    </section>

    <section class="card">
      <strong>Recent Audit Records</strong>
      <table>
        <thead>
          <tr><th>Call ID</th><th>Status</th><th>Severity</th><th>Action</th><th>Findings</th><th>Evidence / Detail</th></tr>
        </thead>
        <tbody id="auditRows"></tbody>
      </table>
    </section>
  </div>
<script>
async function refresh() {
  const [sumResp, listResp] = await Promise.all([fetch('/summary'), fetch('/audits?limit=30')]);
  const s = await sumResp.json();
  const rows = await listResp.json();
  document.getElementById('kpis').innerHTML = [
    ['Total Records', s.total_records],
    ['Audited Calls', s.audited_count],
    ['Flagged Calls', s.flagged_calls_count],
    ['Duplicates Skipped', s.duplicate_skipped_count],
    ['Invalid Inputs', s.invalid_input_count],
    ['Avg Latency', s.avg_processing_time_ms.toFixed(3) + ' ms']
  ].map(([k,v]) => `<div class="card"><div class="kpi-label">${k}</div><div class="kpi-val">${v}</div></div>`).join('');

  document.getElementById('auditRows').innerHTML = rows.map(r => {
    const sev = r.max_severity || 'NONE';
    const detail = r.findings.length
      ? r.findings.map(f => `<div><b>${f.rule_id}</b> (turn ${f.turn_index}): ${escapeHtml(f.evidence)}</div>`).join('')
      : (r.error_detail ? escapeHtml(r.error_detail) : '<span style="color:#94a3b8">Clean</span>');
    return `<tr>
      <td><code>${escapeHtml(r.call_id)}</code></td>
      <td>${escapeHtml(r.status)}</td>
      <td><span class="badge ${sev}">${sev}</span></td>
      <td><code>${escapeHtml(r.recommended_action)}</code></td>
      <td>${r.finding_count}</td>
      <td>${detail}</td>
    </tr>`;
  }).join('');
}
function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function submitAudit() {
  const box = document.getElementById('liveResult');
  box.style.display = 'block';
  try {
    const parsed = JSON.parse(document.getElementById('payload').value);
    const resp = await fetch('/audit', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(parsed) });
    box.textContent = JSON.stringify(await resp.json(), null, 2);
    await refresh();
  } catch (err) {
    box.textContent = 'Invalid JSON: ' + err;
  }
}
refresh();
</script>
</body>
</html>"""

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "ruleset_version": engine.ruleset_version,
            "active_rules": len(engine.compiled_rules),
            "total_audits": store.count(),
        }

    @app.get("/rules", response_model=RulesetConfig)
    def get_rules() -> RulesetConfig:
        return ruleset

    @app.post("/audit", response_model=CallAuditResult)
    def audit_single(payload: dict[str, Any] = Body(...)) -> CallAuditResult:
        return processor.audit_record(payload, persist=True)

    @app.post("/audit/batch", response_model=BatchAuditResponse)
    def audit_batch(request: BatchAuditRequest) -> BatchAuditResponse:
        results = processor.audit_batch(request.transcripts, persist=True)
        summary = compute_summary(results)
        return BatchAuditResponse(summary=summary, results=results)

    @app.get("/audits", response_model=list[CallAuditResult])
    def list_audits(
        limit: int = Query(default=50, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        severity: Severity | None = Query(default=None),
        status: AuditStatus | None = Query(default=None),
    ) -> list[CallAuditResult]:
        return store.list_results(
            limit=limit, offset=offset, severity=severity, status=status
        )

    @app.get("/audits/{call_id}", response_model=CallAuditResult)
    def get_audit(call_id: str) -> CallAuditResult:
        found = store.get_by_call_id(call_id)
        if found is None:
            raise HTTPException(status_code=404, detail=f"Call ID not found: {call_id}")
        return found

    @app.get("/summary", response_model=BatchAuditSummary)
    def get_summary() -> BatchAuditSummary:
        return store.summarize()

    @app.get("/export/json")
    def export_json() -> dict[str, Any]:
        results = store.list_results(limit=10000, offset=0)
        summary = store.summarize()
        return {
            "summary": summary.model_dump(mode="json"),
            "results": [r.model_dump(mode="json") for r in results],
        }

    @app.get("/export/csv")
    def export_csv() -> Response:
        results = store.list_results(limit=10000, offset=0)
        buf = io.StringIO()
        fieldnames = [
            "call_id",
            "agent_id",
            "status",
            "max_severity",
            "recommended_action",
            "finding_count",
            "rule_id",
            "finding_severity",
            "turn_index",
            "evidence",
            "explanation",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for res in results:
            if not res.findings:
                writer.writerow(
                    {
                        "call_id": res.call_id,
                        "agent_id": res.agent_id,
                        "status": res.status.value,
                        "max_severity": res.max_severity.value if res.max_severity else "",
                        "recommended_action": res.recommended_action.value,
                        "finding_count": res.finding_count,
                        "rule_id": "",
                        "finding_severity": "",
                        "turn_index": "",
                        "evidence": "",
                        "explanation": "",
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
                            "recommended_action": res.recommended_action.value,
                            "finding_count": res.finding_count,
                            "rule_id": finding.rule_id,
                            "finding_severity": finding.severity.value,
                            "turn_index": finding.turn_index,
                            "evidence": finding.evidence,
                            "explanation": finding.explanation,
                        }
                    )
        return Response(content=buf.getvalue(), media_type="text/csv")

    return app
