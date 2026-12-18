"""Tests for strict domain models and sanitization/redaction guards."""

from __future__ import annotations

from datetime import date

import pytest

from secqa.models import (
    AssessmentReport,
    EvidenceItem,
    Finding,
    RetestRecord,
    RetestStatus,
    SanitizationError,
    Severity,
    validate_sanitization,
)


def _sample_finding(**overrides: object) -> Finding:
    base: dict[str, object] = {
        "finding_id": "F-001",
        "title": "Synthetic Access Control Finding",
        "asset": "api.demo.example",
        "endpoint": "/api/v1/items/42",
        "parameter": "item_id",
        "severity": Severity.HIGH,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 8.1,
        "cwe_id": "CWE-639",
        "owasp_category": "A01:2021",
        "summary": "Ownership verification was missing on a synthetic resource endpoint.",
        "remediation": "Enforce server-side tenant checks before returning resources.",
        "discovered_on": date(2026, 11, 1),
    }
    base.update(overrides)
    return Finding(**base)  # type: ignore[arg-type]


def test_valid_finding_and_redacted_evidence_pass() -> None:
    ev = EvidenceItem(
        evidence_id="EV-1",
        artifact_type="http_summary",
        summary="Sanitized bearer header verified",
        sanitized_snippet="Authorization: Bearer <REDACTED> -> 200 OK",
        captured_on=date(2026, 11, 1),
    )
    finding = _sample_finding(evidence=[ev])
    assert finding.finding_id == "F-001"
    assert len(finding.evidence) == 1


def test_sanitization_rejects_aws_access_key() -> None:
    with pytest.raises(SanitizationError, match="aws_access_key"):
        validate_sanitization("Found key AKIAIOSFODNN7EXAMPLE in log", "snippet")


def test_sanitization_rejects_github_token() -> None:
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2"
    with pytest.raises(SanitizationError, match="github_token"):
        validate_sanitization(f"token={fake_gh}", "snippet")


def test_sanitization_rejects_jwt_token() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    with pytest.raises(SanitizationError, match="jwt_token"):
        EvidenceItem(
            evidence_id="EV-JWT",
            artifact_type="http_summary",
            summary="Header dump",
            sanitized_snippet=fake_jwt,
            captured_on=date(2026, 11, 1),
        )


def test_sanitization_rejects_private_key_header() -> None:
    with pytest.raises(SanitizationError, match="private_key_header"):
        validate_sanitization("-----BEGIN RSA PRIVATE KEY-----\nabc", "snippet")


def test_sanitization_rejects_raw_bearer_token() -> None:
    with pytest.raises(SanitizationError, match="raw_bearer_secret"):
        validate_sanitization("Authorization: Bearer super_secret_live_token_987654321", "header")


def test_sanitization_rejects_internal_corp_domain() -> None:
    with pytest.raises(SanitizationError, match="internal_corp_domain"):
        _sample_finding(asset="billing.corp.internal")


def test_sanitization_rejects_nda_marker_in_retest_notes() -> None:
    with pytest.raises(SanitizationError, match="confidential_client_marker"):
        RetestRecord(
            finding_id="F-001",
            retest_date=date(2026, 11, 5),
            previous_status=RetestStatus.OPEN,
            new_status=RetestStatus.FIXED,
            verifier="QA Reviewer",
            notes="Verified on CONFIDENTIAL-CLIENT-INTERNAL staging.",
        )


def test_finding_rejects_invalid_cwe_and_owasp() -> None:
    with pytest.raises(ValueError, match="Invalid CWE"):
        _sample_finding(cwe_id="CWE-0")
    with pytest.raises(ValueError, match="Unsupported OWASP"):
        _sample_finding(owasp_category="A99:2021")


def test_finding_rejects_invalid_cvss_range() -> None:
    with pytest.raises(ValueError, match="cvss_score"):
        _sample_finding(cvss_score=11.0)


def test_assessment_report_severity_counts_and_ordering() -> None:
    f_low = _sample_finding(finding_id="F-LOW", severity=Severity.LOW, cvss_score=3.1)
    f_crit = _sample_finding(finding_id="F-CRIT", severity=Severity.CRITICAL, cvss_score=9.8)
    report = AssessmentReport(
        report_id="R-1",
        engagement_name="Synthetic Audit",
        target_scope=("api.demo.example",),
        assessment_window="2026-11-01 to 2026-11-05",
        author="Shoaib Bin Rashid",
        generated_on=date(2026, 11, 6),
        findings=[f_low, f_crit],
    )
    counts = report.severity_counts()
    assert counts[Severity.CRITICAL] == 1
    assert counts[Severity.LOW] == 1
    assert counts[Severity.MEDIUM] == 0
    assert [f.finding_id for f in report.findings_by_severity()] == ["F-CRIT", "F-LOW"]
