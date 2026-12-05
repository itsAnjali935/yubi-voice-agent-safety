"""Pre-compiled rule evaluation engine for voice-agent transcripts."""

from __future__ import annotations

from voice_audit.models import AuditFinding, CallTranscript, RulesetConfig
from voice_audit.rules.base import CompiledRule, split_sentences


class RuleEngine:
    """Evaluates a validated RulesetConfig against CallTranscript objects."""

    def __init__(self, ruleset: RulesetConfig) -> None:
        self.ruleset = ruleset
        self.ruleset_version = ruleset.ruleset_version
        self.compiled_rules = [
            CompiledRule(rule) for rule in ruleset.rules if rule.enabled
        ]

    def evaluate(self, transcript: CallTranscript) -> list[AuditFinding]:
        """Run all enabled rules across transcript turns in deterministic order."""
        findings: list[AuditFinding] = []
        for turn in transcript.turns:
            sentences = split_sentences(turn.normalized_text)
            for compiled in self.compiled_rules:
                findings.extend(compiled.evaluate_turn(turn, sentences))
        return findings
