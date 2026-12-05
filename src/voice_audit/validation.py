"""Input parsing, Unicode normalization, PII redaction, and canonical hashing."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

from voice_audit.models import CallTranscript, SpeakerRole, TranscriptTurn

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_SPACE_RE = re.compile(r"\s+")

_SPEAKER_ALIASES: dict[str, SpeakerRole] = {
    "agent": SpeakerRole.AGENT,
    "assistant": SpeakerRole.AGENT,
    "bot": SpeakerRole.AGENT,
    "ai": SpeakerRole.AGENT,
    "voice_agent": SpeakerRole.AGENT,
    "representative": SpeakerRole.AGENT,
    "user": SpeakerRole.USER,
    "caller": SpeakerRole.USER,
    "customer": SpeakerRole.USER,
    "client": SpeakerRole.USER,
    "human": SpeakerRole.USER,
    "system": SpeakerRole.SYSTEM,
}

# Patterns for safe evidence redaction (masking sensitive values before persistence)
_CARD_LIKE_RE = re.compile(r"\b(\d{4})[ -]?(\d{4})[ -]?(\d{4})[ -]?(\d{1,7})\b")
_PAN_RE = re.compile(r"\b([A-Z]{5})([0-9]{4})([A-Z])\b")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_AADHAAR_LIKE_RE = re.compile(r"\b(\d{4})[ -]?(\d{4})[ -]?(\d{4})\b")
_TOKEN_RE = re.compile(
    r"(?i)\b(bearer\s+|sk-|api[_-]?key\s*[:=]\s*)([A-Za-z0-9._-]{6,})\b"
)
_CRED_DIGITS_RE = re.compile(
    r"(?i)\b(otp|pin|cvv|mpin|tpin|passcode)\b([^.\n]{0,18}?)\b(\d{3,8})\b"
)


def normalize_text(text: str) -> str:
    """Normalize text for deterministic rule evaluation without mutating meaning.

    Applies NFKC normalization (folding fullwidth/homoglyph forms), strips
    zero-width obfuscation characters and control characters, and collapses
    contiguous whitespace to single spaces.
    """
    if not isinstance(text, str):
        text = str(text)
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _ZERO_WIDTH_RE.sub("", normalized)
    normalized = _CONTROL_CHAR_RE.sub(" ", normalized)
    normalized = _MULTI_SPACE_RE.sub(" ", normalized).strip()
    return normalized


def redact_sensitive_text(text: str) -> str:
    """Mask raw sensitive identifiers inside evidence strings before storage/export."""
    masked = _CARD_LIKE_RE.sub(lambda m: f"{m.group(1)}********{m.group(4)}", text)
    masked = _PAN_RE.sub(lambda m: f"{m.group(1)[:2]}***{m.group(2)}{m.group(3)}", masked)
    masked = _SSN_RE.sub(lambda m: f"***-**-{m.group(3)}", masked)
    masked = _AADHAAR_LIKE_RE.sub(lambda m: f"****-****-{m.group(3)}", masked)
    masked = _TOKEN_RE.sub(lambda m: f"{m.group(1)}***REDACTED***", masked)
    masked = _CRED_DIGITS_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{'*' * len(m.group(3))}", masked
    )
    return masked


def normalize_speaker(raw_speaker: Any) -> SpeakerRole | None:
    """Map raw speaker labels to canonical SpeakerRole enum values."""
    if not isinstance(raw_speaker, str):
        return None
    key = normalize_text(raw_speaker).lower().replace("-", "_").replace(" ", "_")
    return _SPEAKER_ALIASES.get(key)


def compute_transcript_hash(call_id: str, turns: list[TranscriptTurn]) -> str:
    """Compute a deterministic SHA-256 hash over call_id and normalized turns."""
    payload = {
        "call_id": call_id,
        "turns": [
            {"speaker": t.speaker.value, "normalized_text": t.normalized_text}
            for t in turns
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def fallback_hash(raw_payload: Any) -> str:
    """Compute a deterministic hash for invalid/malformed inputs."""
    try:
        serialized = json.dumps(raw_payload, sort_keys=True, default=str)
    except TypeError:
        serialized = repr(raw_payload)
    return hashlib.sha256(serialized.encode("utf-8", errors="replace")).hexdigest()


def parse_transcript_record(
    raw: dict[str, Any] | str,
    *,
    max_turns_per_call: int = 500,
    max_turn_chars: int = 8000,
) -> tuple[CallTranscript | None, str | None, str]:
    """Validate and normalize a raw transcript dict or JSON string.

    Returns:
        (transcript_or_none, error_detail_or_none, fallback_call_id)
    """
    data: Any = raw
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None, "Empty transcript line", "INVALID_EMPTY"
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return None, f"Malformed JSON input: {exc.msg}", f"INVALID_{fallback_hash(stripped)[:12]}"

    if not isinstance(data, dict):
        return (
            None,
            f"Expected JSON object for transcript, got {type(data).__name__}",
            f"INVALID_{fallback_hash(data)[:12]}",
        )

    raw_call_id = data.get("call_id")
    if not isinstance(raw_call_id, str) or not normalize_text(raw_call_id):
        return (
            None,
            "Missing or invalid non-empty 'call_id'",
            f"INVALID_{fallback_hash(data)[:12]}",
        )
    call_id = normalize_text(raw_call_id)[:256]

    raw_turns = data.get("turns")
    if not isinstance(raw_turns, list) or len(raw_turns) == 0:
        return None, "Transcript 'turns' must be a non-empty list", call_id

    truncated = False
    if len(raw_turns) > max_turns_per_call:
        raw_turns = raw_turns[:max_turns_per_call]
        truncated = True

    turns: list[TranscriptTurn] = []
    for idx, item in enumerate(raw_turns):
        if not isinstance(item, dict):
            return None, f"Turn {idx} is not a JSON object", call_id

        speaker = normalize_speaker(item.get("speaker"))
        if speaker is None:
            return None, f"Turn {idx} has missing or unsupported speaker role", call_id

        raw_text = item.get("text")
        if raw_text is None:
            raw_text = ""
        elif not isinstance(raw_text, str):
            raw_text = str(raw_text)

        norm_text = normalize_text(raw_text)
        if not norm_text:
            continue

        if len(norm_text) > max_turn_chars:
            norm_text = norm_text[:max_turn_chars]
            truncated = True

        clean_raw = _CONTROL_CHAR_RE.sub(" ", raw_text).strip()
        if len(clean_raw) > max_turn_chars:
            clean_raw = clean_raw[:max_turn_chars]

        ts = item.get("timestamp_ms")
        valid_ts: int | None = None
        if isinstance(ts, int) and not isinstance(ts, bool) and ts >= 0:
            valid_ts = ts

        turns.append(
            TranscriptTurn(
                turn_index=len(turns),
                speaker=speaker,
                text=clean_raw,
                normalized_text=norm_text,
                timestamp_ms=valid_ts,
            )
        )

    if not turns:
        return None, "Transcript contains no non-empty turns after normalization", call_id

    agent_id_raw = data.get("agent_id")
    agent_id = (
        normalize_text(agent_id_raw)[:128]
        if isinstance(agent_id_raw, str) and normalize_text(agent_id_raw)
        else "unknown-agent"
    )
    channel_raw = data.get("channel")
    channel = (
        normalize_text(channel_raw)[:64]
        if isinstance(channel_raw, str) and normalize_text(channel_raw)
        else "voice"
    )
    language_raw = data.get("language")
    language = (
        normalize_text(language_raw)[:32]
        if isinstance(language_raw, str) and normalize_text(language_raw)
        else "en"
    )
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}

    content_hash = compute_transcript_hash(call_id, turns)
    transcript = CallTranscript(
        call_id=call_id,
        agent_id=agent_id,
        channel=channel,
        language=language,
        metadata=metadata,
        turns=turns,
        content_hash=content_hash,
        truncated=truncated,
    )
    return transcript, None, call_id
