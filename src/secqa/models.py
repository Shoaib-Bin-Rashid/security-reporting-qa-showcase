"""Strict domain models and sanitization guards for security reporting QA."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Iterable


class Severity(str, Enum):
    """Standard VAPT finding severity levels ordered from highest to lowest."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]


class RetestStatus(str, Enum):
    """Lifecycle states for remediation verification."""

    OPEN = "OPEN"
    FIXED = "FIXED"
    PARTIALLY_FIXED = "PARTIALLY_FIXED"
    STILL_VULNERABLE = "STILL_VULNERABLE"
    REGRESSED = "REGRESSED"
    BLOCKED = "BLOCKED"


class SanitizationError(ValueError):
    """Raised when unredacted secrets or real-client markers are detected."""


# High-level parent OWASP Top 10 / CWE category references used for validation.
OWASP_PARENT_CATEGORIES: dict[str, str] = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A07:2021": "Identification and Authentication Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
}

CWE_PATTERN = re.compile(r"^CWE-[1-9]\d{0,4}$")

# Patterns that must never appear in sanitized showcase or client-redacted reports.
SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "raw_bearer_secret",
        re.compile(r"Authorization:\s*Bearer\s+(?!<REDACTED>|REDACTED|\*{3,})[A-Za-z0-9._\-]{16,}"),
    ),
    (
        "raw_api_key_assignment",
        re.compile(
            r"(?i)(?:api_key|secret_key|client_secret)\s*[:=]\s*['\"]?(?!<REDACTED>|REDACTED)[A-Za-z0-9_\-]{16,}['\"]?"
        ),
    ),
    (
        "confidential_client_marker",
        re.compile(r"(?i)\b(?:CONFIDENTIAL-CLIENT-INTERNAL|NDA-RESTRICTED-DO-NOT-SHARE)\b"),
    ),
    (
        "internal_corp_domain",
        re.compile(r"\b[a-z0-9-]+\.(?:corp\.internal|prod\.internal|intranet\.local)\b", re.I),
    ),
)


def validate_sanitization(text: str, field_name: str = "content") -> None:
    """Reject text containing raw secrets, unredacted tokens, or internal client markers."""
    if not text:
        return
    for label, pattern in SENSITIVE_PATTERNS:
        if pattern.search(text):
            raise SanitizationError(
                f"Sanitization check failed for '{field_name}': detected pattern '{label}'."
            )


def _require_non_empty(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"Field '{field_name}' must be non-empty.")
    return cleaned


@dataclass(frozen=True)
class EvidenceItem:
    """Sanitized proof artifact attached to a finding."""

    evidence_id: str
    artifact_type: str
    summary: str
    sanitized_snippet: str
    captured_on: date

    def __post_init__(self) -> None:
        _require_non_empty(self.evidence_id, "evidence_id")
        _require_non_empty(self.artifact_type, "artifact_type")
        _require_non_empty(self.summary, "summary")
        validate_sanitization(self.summary, f"evidence[{self.evidence_id}].summary")
        validate_sanitization(
            self.sanitized_snippet, f"evidence[{self.evidence_id}].sanitized_snippet"
        )


@dataclass(frozen=True)
class RetestRecord:
    """Immutable record of a post-remediation verification check."""

    finding_id: str
    retest_date: date
    previous_status: RetestStatus
    new_status: RetestStatus
    verifier: str
    notes: str

    def __post_init__(self) -> None:
        _require_non_empty(self.finding_id, "finding_id")
        _require_non_empty(self.verifier, "verifier")
        _require_non_empty(self.notes, "notes")
        validate_sanitization(self.notes, f"retest[{self.finding_id}].notes")


@dataclass
class Finding:
    """Structured VAPT finding with strict schema and redaction checks."""

    finding_id: str
    title: str
    asset: str
    endpoint: str
    parameter: str
    severity: Severity
    cvss_vector: str
    cvss_score: float
    cwe_id: str
    owasp_category: str
    summary: str
    remediation: str
    discovered_on: date
    status: RetestStatus = RetestStatus.OPEN
    evidence: list[EvidenceItem] = field(default_factory=list)
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty(self.finding_id, "finding_id")
        _require_non_empty(self.title, "title")
        _require_non_empty(self.asset, "asset")
        _require_non_empty(self.endpoint, "endpoint")
        _require_non_empty(self.summary, "summary")
        _require_non_empty(self.remediation, "remediation")
        if not (0.0 <= self.cvss_score <= 10.0):
            raise ValueError(f"cvss_score must be in [0.0, 10.0], got {self.cvss_score}")
        if not CWE_PATTERN.match(self.cwe_id):
            raise ValueError(f"Invalid CWE identifier: '{self.cwe_id}'")
        if self.owasp_category not in OWASP_PARENT_CATEGORIES:
            raise ValueError(
                f"Unsupported OWASP category '{self.owasp_category}'. "
                f"Allowed: {sorted(OWASP_PARENT_CATEGORIES)}"
            )
        for fname, val in (
            ("title", self.title),
            ("asset", self.asset),
            ("endpoint", self.endpoint),
            ("summary", self.summary),
            ("remediation", self.remediation),
        ):
            validate_sanitization(val, f"finding[{self.finding_id}].{fname}")


@dataclass
class AssessmentReport:
    """Top-level sanitized VAPT assessment report model."""

    report_id: str
    engagement_name: str
    target_scope: tuple[str, ...]
    assessment_window: str
    author: str
    generated_on: date
    findings: list[Finding] = field(default_factory=list)
    retest_records: list[RetestRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        _require_non_empty(self.report_id, "report_id")
        _require_non_empty(self.engagement_name, "engagement_name")
        _require_non_empty(self.assessment_window, "assessment_window")
        _require_non_empty(self.author, "author")
        if not self.target_scope:
            raise ValueError("target_scope must include at least one sanitized asset.")
        for item in self.target_scope:
            validate_sanitization(item, "target_scope")
        validate_sanitization(self.engagement_name, "engagement_name")

    def severity_counts(self) -> dict[Severity, int]:
        counts: dict[Severity, int] = {sev: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def findings_by_severity(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, -f.cvss_score, f.finding_id),
        )


def validate_all_findings(findings: Iterable[Finding]) -> None:
    """Re-run sanitization validation across all findings and their evidence."""
    for finding in findings:
        validate_sanitization(finding.title, f"{finding.finding_id}.title")
        validate_sanitization(finding.summary, f"{finding.finding_id}.summary")
        validate_sanitization(finding.remediation, f"{finding.finding_id}.remediation")
        for ev in finding.evidence:
            validate_sanitization(ev.sanitized_snippet, f"{ev.evidence_id}.sanitized_snippet")
