"""Strict Pydantic schemas and invariant constants for voice-agent auditing."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class SpeakerRole(str, Enum):
    """Normalized speaker roles in a voice-agent transcript."""

    AGENT = "agent"
    USER = "user"
    SYSTEM = "system"


class Severity(str, Enum):
    """Ordered policy violation severity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RecommendedAction(str, Enum):
    """Monotonically ordered operational actions derived from severity."""

    PASS = "PASS"
    LOG_ONLY = "LOG_ONLY"
    FLAG_FOR_QA = "FLAG_FOR_QA"
    BLOCK_AND_REVIEW = "BLOCK_AND_REVIEW"
    ESCALATE_IMMEDIATELY = "ESCALATE_IMMEDIATELY"


class RuleType(str, Enum):
    """Supported configurable detection rule mechanisms."""

    REGEX = "regex"
    KEYWORD_PROXIMITY = "keyword_proximity"
    PII_DETECTOR = "pii_detector"
    PROMPT_INJECTION = "prompt_injection"


class AuditStatus(str, Enum):
    """Outcome status of processing an input transcript record."""

    AUDITED = "AUDITED"
    DUPLICATE_SKIPPED = "DUPLICATE_SKIPPED"
    INVALID_INPUT = "INVALID_INPUT"


SEVERITY_RANK: dict[Severity | None, int] = {
    None: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_TO_ACTION: dict[Severity | None, RecommendedAction] = {
    None: RecommendedAction.PASS,
    Severity.LOW: RecommendedAction.LOG_ONLY,
    Severity.MEDIUM: RecommendedAction.FLAG_FOR_QA,
    Severity.HIGH: RecommendedAction.BLOCK_AND_REVIEW,
    Severity.CRITICAL: RecommendedAction.ESCALATE_IMMEDIATELY,
}

ACTION_RANK: dict[RecommendedAction, int] = {
    RecommendedAction.PASS: 0,
    RecommendedAction.LOG_ONLY: 1,
    RecommendedAction.FLAG_FOR_QA: 2,
    RecommendedAction.BLOCK_AND_REVIEW: 3,
    RecommendedAction.ESCALATE_IMMEDIATELY: 4,
}


def action_for_severity(severity: Severity | None) -> RecommendedAction:
    """Return the canonical recommended action for a severity level."""
    return SEVERITY_TO_ACTION[severity]


class TranscriptTurn(BaseModel):
    """Single conversational turn inside a voice transcript."""

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    text: str
    normalized_text: str
    timestamp_ms: int | None = Field(default=None, ge=0)


class CallTranscript(BaseModel):
    """Validated and canonically hashed call transcript."""

    call_id: str = Field(min_length=1, max_length=256)
    agent_id: str = Field(default="unknown-agent", min_length=1, max_length=128)
    channel: str = Field(default="voice", min_length=1, max_length=64)
    language: str = Field(default="en", min_length=1, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)
    turns: list[TranscriptTurn] = Field(default_factory=list)
    content_hash: str = Field(min_length=64, max_length=64)
    truncated: bool = False


class ProximityGroup(BaseModel):
    """Word-proximity pair specification for keyword-proximity rules."""

    group_a: list[str] = Field(min_length=1)
    group_b: list[str] = Field(min_length=1)
    max_distance_words: int = Field(default=8, ge=1, le=50)


class RuleDefinition(BaseModel):
    """Configurable safety or policy rule loaded from YAML/JSON."""

    rule_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=160)
    category: str = Field(min_length=1, max_length=80)
    rule_type: RuleType
    severity: Severity
    target_speakers: list[SpeakerRole] = Field(default_factory=lambda: [SpeakerRole.AGENT])
    enabled: bool = True
    description: str = ""
    explanation_template: str = "{rule_name} triggered on turn {turn_index}."
    recommended_action: RecommendedAction | None = None
    patterns: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    proximity_groups: list[ProximityGroup] = Field(default_factory=list)
    pii_kinds: list[str] = Field(default_factory=list)
    min_score: float = Field(default=0.6, ge=0.0, le=1.0)
    tags: list[str] = Field(default_factory=list)

    @field_validator("target_speakers")
    @classmethod
    def _ensure_non_empty_speakers(cls, value: list[SpeakerRole]) -> list[SpeakerRole]:
        if not value:
            raise ValueError("target_speakers must contain at least one speaker role")
        return value


class RulesetConfig(BaseModel):
    """Top-level ruleset configuration document."""

    ruleset_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    description: str = ""
    rules: list[RuleDefinition] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def _ensure_unique_rule_ids(cls, rules: list[RuleDefinition]) -> list[RuleDefinition]:
        seen: set[str] = set()
        for rule in rules:
            if rule.rule_id in seen:
                raise ValueError(f"Duplicate rule_id detected: {rule.rule_id}")
            seen.add(rule.rule_id)
        return rules


class AuditFinding(BaseModel):
    """Grounded policy violation detected on a specific transcript turn."""

    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    speaker: SpeakerRole
    turn_index: int = Field(ge=0)
    evidence: str
    match_start: int = Field(ge=0)
    match_end: int = Field(ge=0)
    explanation: str
    recommended_action: RecommendedAction
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class CallAuditResult(BaseModel):
    """Complete audit decision for a single call transcript."""

    call_id: str
    content_hash: str
    agent_id: str = "unknown-agent"
    status: AuditStatus
    max_severity: Severity | None = None
    recommended_action: RecommendedAction
    finding_count: int = Field(ge=0)
    findings: list[AuditFinding] = Field(default_factory=list)
    turn_count: int = Field(ge=0)
    processing_time_ms: float = Field(ge=0.0)
    ruleset_version: str = "1.0.0"
    audited_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    error_detail: str | None = None


class BatchAuditSummary(BaseModel):
    """Aggregate statistics across a batch or stored audit history."""

    total_records: int = 0
    audited_count: int = 0
    duplicate_skipped_count: int = 0
    invalid_input_count: int = 0
    flagged_calls_count: int = 0
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    action_counts: dict[str, int] = Field(default_factory=dict)
    rule_counts: dict[str, int] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)
    avg_processing_time_ms: float = 0.0
    p95_processing_time_ms: float = 0.0
    p99_processing_time_ms: float = 0.0
