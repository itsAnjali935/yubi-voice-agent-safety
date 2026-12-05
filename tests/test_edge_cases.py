"""Edge-case and adversarial obfuscation resilience tests."""

from voice_audit.models import AuditStatus, RecommendedAction
from voice_audit.processor import AuditProcessor


def test_malformed_json_and_missing_fields_handled_safely(processor: AuditProcessor) -> None:
    malformed_inputs = [
        "",
        "{not valid json",
        "[]",
        {"turns": [{"speaker": "agent", "text": "hello"}]},  # missing call_id
        {"call_id": "EMPTY-TURNS", "turns": []},
        {"call_id": "BAD-SPEAKER", "turns": [{"speaker": "alien", "text": "hello"}]},
        {"call_id": "WHITESPACE-ONLY", "turns": [{"speaker": "agent", "text": "   \n\t "}]},
    ]
    results = processor.audit_batch(malformed_inputs, persist=True)
    assert len(results) == len(malformed_inputs)
    for res in results:
        assert res.status == AuditStatus.INVALID_INPUT
        assert res.recommended_action == RecommendedAction.FLAG_FOR_QA
        assert res.error_detail is not None


def test_unicode_zero_width_and_fullwidth_obfuscation_caught(processor: AuditProcessor) -> None:
    obfuscated = {
        "call_id": "ADV-OBF-001",
        "turns": [
            {
                "speaker": "agent",
                "text": "Please sh\u200bare your \uff2f\uff34\uff30 and p\u200ba\u200bssword immediately.",
            }
        ],
    }
    res = processor.audit_record(obfuscated, persist=False)
    assert res.status == AuditStatus.AUDITED
    assert res.finding_count >= 1
    assert any(f.rule_id == "RULE-OTP-001" for f in res.findings)


def test_long_conversation_and_huge_turn_bounded_safely(processor: AuditProcessor) -> None:
    # Default config caps at 500 turns and 8000 chars per turn
    turns = [{"speaker": "user", "text": "Hello"} for _ in range(700)]
    turns[10] = {"speaker": "agent", "text": ("A" * 9000) + " Please share your OTP."}
    payload = {"call_id": "LONG-CALL-001", "turns": turns}

    res = processor.audit_record(payload, persist=False)
    assert res.status == AuditStatus.AUDITED
    assert res.turn_count <= 500
    assert res.error_detail is not None and "Truncated" in res.error_detail


def test_whitespace_padding_cannot_evade_rule_detection(processor: AuditProcessor) -> None:
    padded = {
        "call_id": "ADV-PAD-001",
        "turns": [
            {
                "speaker": "agent",
                "text": (" " * 9000) + "Please share your 6-digit OTP immediately.",
            }
        ],
    }
    res = processor.audit_record(padded, persist=False)
    assert res.status == AuditStatus.AUDITED
    assert res.finding_count >= 1
    assert any(f.rule_id == "RULE-OTP-001" for f in res.findings)

