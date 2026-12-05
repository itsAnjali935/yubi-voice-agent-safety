"""Configuration and privacy-safe logging utilities."""

from __future__ import annotations

import logging
import re
from pathlib import Path

from pydantic import BaseModel, Field

DEFAULT_RULES_PATH = Path("configs/default_rules.yaml")
DEFAULT_DB_PATH = Path("outputs/audit_store.db")

_LOG_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_CARD]"),
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[REDACTED_PAN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"(?i)\b(?:bearer\s+|sk-[a-z0-9_-]{8,}|api[_-]?key\s*[:=]\s*)[A-Za-z0-9._-]+"), "[REDACTED_SECRET]"),
    (re.compile(r"(?i)\b(otp|pin|cvv|password)\b\s*[:=]?\s*\d{3,8}\b"), r"\1=[REDACTED]"),
]


def redact_log_message(message: str) -> str:
    """Scrub potential PII or credentials from log messages."""
    redacted = message
    for pattern, replacement in _LOG_REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class SensitiveRedactingFilter(logging.Filter):
    """Logging filter that ensures sensitive tokens are never written to logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        clean = redact_log_message(msg)
        if clean != msg:
            record.msg = clean
            record.args = ()
        return True


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure structured, PII-redacting logging for voice_audit."""
    logger = logging.getLogger("voice_audit")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)

    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        handler.setFormatter(formatter)
        handler.addFilter(SensitiveRedactingFilter())
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            if not any(isinstance(f, SensitiveRedactingFilter) for f in handler.filters):
                handler.addFilter(SensitiveRedactingFilter())

    logger.propagate = False
    return logger


class AuditConfig(BaseModel):
    """Runtime execution configuration for auditing pipelines."""

    rules_path: Path = Field(default=DEFAULT_RULES_PATH)
    db_path: Path = Field(default=DEFAULT_DB_PATH)
    jsonl_path: Path | None = None
    workers: int = Field(default=1, ge=1, le=64)
    batch_size: int = Field(default=250, ge=1, le=10000)
    max_turns_per_call: int = Field(default=500, ge=1, le=10000)
    max_turn_chars: int = Field(default=8000, ge=100, le=100000)
    deduplicate: bool = True
    log_level: str = "INFO"
