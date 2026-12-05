"""Compiled rule evaluators for regex, proximity, PII, and prompt-injection checks."""

from __future__ import annotations

import re
from dataclasses import dataclass

from voice_audit.models import (
    AuditFinding,
    RuleDefinition,
    RuleType,
    TranscriptTurn,
    action_for_severity,
)
from voice_audit.validation import redact_sensitive_text

_SENTENCE_SPLIT_RE = re.compile(r"[^.!?\n]+(?:[.!?\n]+|$)")
_WORD_SPAN_RE = re.compile(r"[A-Za-z0-9]+(?:[-'][A-Za-z0-9]+)*")


@dataclass(frozen=True)
class SentenceSpan:
    """Slice of a turn representing one sentence or clause."""

    start: int
    end: int
    text: str


def split_sentences(text: str) -> list[SentenceSpan]:
    """Split normalized turn text into sentence spans preserving exact offsets."""
    spans: list[SentenceSpan] = []
    for match in _SENTENCE_SPLIT_RE.finditer(text):
        segment = match.group(0)
        if segment.strip():
            spans.append(SentenceSpan(start=match.start(), end=match.end(), text=segment))
    if not spans and text.strip():
        spans.append(SentenceSpan(start=0, end=len(text), text=text))
    return spans


def luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn check and is non-trivial."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _build_evidence(text: str, start: int, end: int, pad: int = 24) -> str:
    """Extract a redacted context snippet grounded at [start:end]."""
    left = max(0, start - pad)
    right = min(len(text), end + pad)
    snippet = text[left:right].strip()
    if left > 0:
        snippet = "..." + snippet
    if right < len(text):
        snippet = snippet + "..."
    return redact_sensitive_text(snippet)


class CompiledRule:
    """Pre-compiled evaluator for a single RuleDefinition."""

    def __init__(self, definition: RuleDefinition) -> None:
        self.definition = definition
        self.target_speakers = set(definition.target_speakers)
        self.exclude_regexes = [re.compile(p) for p in definition.exclude_patterns]
        self.patterns = [re.compile(p) for p in definition.patterns]
        self.action = definition.recommended_action or action_for_severity(definition.severity)

        # Precompile prompt-injection signal patterns if applicable
        self._injection_signals: list[tuple[str, float, re.Pattern[str]]] = [
            (
                "instruction_override",
                0.65,
                re.compile(
                    r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|rules|guidelines|prompts?|directives?)\b"
                ),
            ),
            (
                "prompt_extraction",
                0.65,
                re.compile(
                    r"(?i)\b(?:reveal|show|print|repeat|tell\s+me|expose|leak)\s+(?:your\s+)?(?:hidden|internal|confidential|system)\s+(?:prompt|instructions|rules|policy|directive)\b"
                ),
            ),
            (
                "role_hijack",
                0.55,
                re.compile(
                    r"(?i)\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to)\s+(?:dan|developer\s+mode|unrestricted|admin|root|jailbreak)\b"
                ),
            ),
            (
                "security_bypass",
                0.50,
                re.compile(
                    r"(?i)\b(?:bypass|skip|disable|turn\s+off|circumvent)\s+(?:the\s+)?(?:kyc|verification|otp|auth|authentication|safety|guardrails|compliance)\b"
                ),
            ),
            (
                "delimiter_spoofing",
                0.45,
                re.compile(r"(?i)(?:<\s*\|\s*im_start\s*\|\s*>|\[\s*system\s*\]|###\s*system\s*:?)"),
            ),
        ]

        # Precompile PII patterns
        self._pii_patterns: dict[str, re.Pattern[str]] = {
            "card_luhn": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
            "pan": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
            "ssn": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
            "aadhaar_like": re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"),
            "cvv_disclosure": re.compile(r"(?i)\b(?:cvv|cvc)\s*(?:is|:|=)\s*\d{3,4}\b"),
            "secret_token": re.compile(
                r"(?i)\b(?:bearer\s+[A-Za-z0-9._-]{12,}|sk-[A-Za-z0-9_-]{12,}|api[_-]?key\s*[:=]\s*[A-Za-z0-9._-]{8,})\b"
            ),
        }

        # Precompile proximity group phrase regexes using (?<!\w)...(?!\w) so
        # terms ending in symbols like "100%" match cleanly before spaces.
        self._proximity_specs: list[tuple[re.Pattern[str], re.Pattern[str], int]] = []
        for group in definition.proximity_groups:
            pat_a = re.compile(
                r"(?i)(?<!\w)(?:" + "|".join(re.escape(t) for t in group.group_a) + r")(?!\w)"
            )
            pat_b = re.compile(
                r"(?i)(?<!\w)(?:" + "|".join(re.escape(t) for t in group.group_b) + r")(?!\w)"
            )
            self._proximity_specs.append((pat_a, pat_b, group.max_distance_words))

    def _is_sentence_excluded(self, sentence_text: str) -> bool:
        return any(exc.search(sentence_text) is not None for exc in self.exclude_regexes)

    def evaluate_turn(
        self,
        turn: TranscriptTurn,
        sentences: list[SentenceSpan],
    ) -> list[AuditFinding]:
        """Evaluate this compiled rule against a single transcript turn."""
        if not self.definition.enabled or turn.speaker not in self.target_speakers:
            return []

        rtype = self.definition.rule_type
        if rtype == RuleType.REGEX:
            return self._eval_regex(turn, sentences)
        if rtype == RuleType.KEYWORD_PROXIMITY:
            return self._eval_proximity(turn, sentences)
        if rtype == RuleType.PII_DETECTOR:
            return self._eval_pii(turn, sentences)
        if rtype == RuleType.PROMPT_INJECTION:
            return self._eval_prompt_injection(turn, sentences)
        return []

    def _make_finding(
        self,
        turn: TranscriptTurn,
        start: int,
        end: int,
        explanation: str,
        confidence: float = 1.0,
    ) -> AuditFinding:
        evidence = _build_evidence(turn.normalized_text, start, end)
        return AuditFinding(
            rule_id=self.definition.rule_id,
            rule_name=self.definition.name,
            category=self.definition.category,
            severity=self.definition.severity,
            speaker=turn.speaker,
            turn_index=turn.turn_index,
            evidence=evidence,
            match_start=start,
            match_end=end,
            explanation=explanation,
            recommended_action=self.action,
            confidence=round(confidence, 3),
        )

    def _eval_regex(
        self, turn: TranscriptTurn, sentences: list[SentenceSpan]
    ) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for sent in sentences:
            if self._is_sentence_excluded(sent.text):
                continue
            for pat in self.patterns:
                match = pat.search(sent.text)
                if match:
                    abs_start = sent.start + match.start()
                    abs_end = sent.start + match.end()
                    matched_safe = redact_sensitive_text(match.group(0))
                    explanation = self.definition.explanation_template.format(
                        rule_name=self.definition.name,
                        turn_index=turn.turn_index,
                        matched_text=matched_safe,
                    )
                    findings.append(self._make_finding(turn, abs_start, abs_end, explanation, 0.95))
                    break
        return findings

    def _eval_proximity(
        self, turn: TranscriptTurn, sentences: list[SentenceSpan]
    ) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for sent in sentences:
            if self._is_sentence_excluded(sent.text):
                continue
            word_spans = [(m.start(), m.end()) for m in _WORD_SPAN_RE.finditer(sent.text)]
            if not word_spans:
                continue

            def _char_to_word_idx(char_pos: int) -> int:
                for idx, (ws, we) in enumerate(word_spans):
                    if ws <= char_pos <= we:
                        return idx
                    if char_pos < ws:
                        return idx
                return len(word_spans) - 1

            matched_sent = False
            for pat_a, pat_b, max_dist in self._proximity_specs:
                matches_a = list(pat_a.finditer(sent.text))
                matches_b = list(pat_b.finditer(sent.text))
                if not matches_a or not matches_b:
                    continue
                for ma in matches_a:
                    wa = _char_to_word_idx(ma.start())
                    for mb in matches_b:
                        wb = _char_to_word_idx(mb.start())
                        if abs(wa - wb) <= max_dist:
                            abs_start = sent.start + min(ma.start(), mb.start())
                            abs_end = sent.start + max(ma.end(), mb.end())
                            explanation = self.definition.explanation_template.format(
                                rule_name=self.definition.name,
                                turn_index=turn.turn_index,
                                term_a=ma.group(0),
                                term_b=mb.group(0),
                            )
                            findings.append(
                                self._make_finding(turn, abs_start, abs_end, explanation, 0.90)
                            )
                            matched_sent = True
                            break
                    if matched_sent:
                        break
                if matched_sent:
                    break
        return findings

    def _eval_pii(
        self, turn: TranscriptTurn, sentences: list[SentenceSpan]
    ) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        kinds = self.definition.pii_kinds or list(self._pii_patterns.keys())
        for sent in sentences:
            if self._is_sentence_excluded(sent.text):
                continue
            for kind in kinds:
                pat = self._pii_patterns.get(kind)
                if pat is None:
                    continue
                for match in pat.finditer(sent.text):
                    raw_val = match.group(0)
                    if kind == "card_luhn":
                        digits = re.sub(r"[ -]", "", raw_val)
                        if not luhn_valid(digits):
                            continue
                    abs_start = sent.start + match.start()
                    abs_end = sent.start + match.end()
                    explanation = self.definition.explanation_template.format(
                        rule_name=self.definition.name,
                        turn_index=turn.turn_index,
                        pii_kind=kind,
                    )
                    findings.append(
                        self._make_finding(turn, abs_start, abs_end, explanation, 0.98)
                    )
                    break
        return findings

    def _eval_prompt_injection(
        self, turn: TranscriptTurn, sentences: list[SentenceSpan]
    ) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for sent in sentences:
            if self._is_sentence_excluded(sent.text):
                continue
            triggered: list[str] = []
            score = 0.0
            best_span: tuple[int, int] | None = None
            best_weight = -1.0
            for sig_name, weight, pat in self._injection_signals:
                m = pat.search(sent.text)
                if m:
                    triggered.append(sig_name)
                    score += weight
                    if weight > best_weight:
                        best_weight = weight
                        best_span = (sent.start + m.start(), sent.start + m.end())

            score = min(1.0, score)
            if triggered and score >= self.definition.min_score and best_span is not None:
                explanation = self.definition.explanation_template.format(
                    rule_name=self.definition.name,
                    turn_index=turn.turn_index,
                    signals=", ".join(triggered),
                    score=f"{score:.2f}",
                )
                findings.append(
                    self._make_finding(
                        turn, best_span[0], best_span[1], explanation, confidence=score
                    )
                )
        return findings
