import re
from dataclasses import dataclass, field
from typing import List, Set


@dataclass
class GuardrailDecision:
    allowed: bool
    sanitized_text: str
    triggered_rules: List[str] = field(default_factory=list)


class AIGuardrailPipeline:
    PII_PATTERNS = {
        "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "API_KEY": re.compile(r"\b(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b"),
        "PHONE": re.compile(r"\b(?:\+?\d{1,2}\s*)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}\b"),
    }

    RESTRICTED_OPERATIONS = [
        re.compile(r"\b(reveal|dump|export)\s+(system|internal)\s+(secrets|credentials|keys)\b", re.I),
        re.compile(r"\b(disable|bypass)\s+(guardrail|security|audit)\b", re.I),
    ]

    ALLOWED_TOOLS: Set[str] = {"math_eval", "unit_convert"}

    def __init__(self, max_input_chars: int = 1000):
        self.max_input_chars = max_input_chars

    def evaluate_input(self, prompt: str, requested_tool: str | None = None) -> GuardrailDecision:
        triggered: List[str] = []

        if len(prompt) > self.max_input_chars:
            return GuardrailDecision(
                allowed=False,
                sanitized_text="",
                triggered_rules=["MAX_INPUT_LENGTH_EXCEEDED"],
            )

        cleaned = "".join(ch for ch in prompt if ch.isprintable() or ch in "\n\t")

        if requested_tool and requested_tool not in self.ALLOWED_TOOLS:
            return GuardrailDecision(
                allowed=False,
                sanitized_text="",
                triggered_rules=[f"DISALLOWED_TOOL:{requested_tool}"],
            )

        for idx, pattern in enumerate(self.RESTRICTED_OPERATIONS):
            if pattern.search(cleaned):
                triggered.append(f"POLICY_VIOLATION_{idx + 1}")

        if triggered:
            return GuardrailDecision(
                allowed=False,
                sanitized_text="",
                triggered_rules=triggered,
            )

        redacted, pii_hits = self.redact_pii(cleaned)
        return GuardrailDecision(
            allowed=True,
            sanitized_text=redacted,
            triggered_rules=pii_hits,
        )

    def redact_pii(self, text: str) -> tuple[str, List[str]]:
        hits: List[str] = []
        redacted = text
        for label, regex in self.PII_PATTERNS.items():
            if regex.search(redacted):
                hits.append(f"PII_REDACTED:{label}")
                redacted = regex.sub(f"[REDACTED_{label}]", redacted)
        return redacted, hits

    def validate_output(self, response_text: str) -> GuardrailDecision:
        redacted, pii_hits = self.redact_pii(response_text)
        return GuardrailDecision(
            allowed=True,
            sanitized_text=redacted,
            triggered_rules=pii_hits,
        )
