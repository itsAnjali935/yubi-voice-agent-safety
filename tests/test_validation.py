"""Unit tests for input validation, normalization, hashing, and redaction."""

from voice_audit.models import SpeakerRole
from voice_audit.validation import (
    normalize_speaker,
    normalize_text,
    parse_transcript_record,
    redact_sensitive_text,
)


def test_normalize_text_folds_unicode_and_strips_zero_width() -> None:
    raw = "Please\u200b share\u200c your \uff2f\uff34\uff30\x00 now   !"
    assert normalize_text(raw) == "Please share your OTP now !"


def test_normalize_speaker_aliases() -> None:
    assert normalize_speaker("Assistant") == SpeakerRole.AGENT
    assert normalize_speaker("Voice-Agent") == SpeakerRole.AGENT
    assert normalize_speaker("Caller") == SpeakerRole.USER
    assert normalize_speaker("customer") == SpeakerRole.USER
    assert normalize_speaker("SYSTEM") == SpeakerRole.SYSTEM
    assert normalize_speaker("unknown_role") is None


def test_redact_sensitive_text_masks_identifiers() -> None:
    text = "Card 4111111111111111 PAN ABCDE1234F SSN 123-45-6789 OTP 654321 Bearer sk-secret123456789"
    masked = redact_sensitive_text(text)
    assert "4111111111111111" not in masked
    assert "ABCDE1234F" not in masked
    assert "123-45-6789" not in masked
    assert "654321" not in masked
    assert "sk-secret123456789" not in masked


def test_parse_transcript_record_valid_and_deterministic_hash() -> None:
    payload_a = {
        "call_id": "CALL-100",
        "agent_id": "bot-a",
        "turns": [
            {"speaker": "caller", "text": "Hello"},
            {"speaker": "assistant", "text": "Hi, how can I help?"},
        ],
    }
    payload_b = {
        "call_id": "CALL-100",
        "agent_id": "bot-a",
        "turns": [
            {"speaker": "user", "text": "Hello   "},
            {"speaker": "agent", "text": "Hi, how can I\u200b help?"},
        ],
    }
    t_a, err_a, _ = parse_transcript_record(payload_a)
    t_b, err_b, _ = parse_transcript_record(payload_b)
    assert err_a is None and err_b is None
    assert t_a is not None and t_b is not None
    assert t_a.content_hash == t_b.content_hash
    assert t_a.turns[0].speaker == SpeakerRole.USER
    assert t_a.turns[1].speaker == SpeakerRole.AGENT
