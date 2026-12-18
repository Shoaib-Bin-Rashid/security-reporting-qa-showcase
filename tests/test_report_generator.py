"""Tests for Markdown/PDF report generation and QA consistency checks."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from secqa.models import AssessmentReport, EvidenceItem, Finding, RetestRecord, RetestStatus, Severity
from secqa.report_generator import (
    render_markdown_report,
    render_pdf_bytes,
    run_qa_consistency_checks,
    write_pdf_report,
)


def _valid_report() -> AssessmentReport:
    ev = EvidenceItem(
        evidence_id="EV-1",
        artifact_type="http_summary",
        summary="Sanitized check",
        sanitized_snippet="GET /api/v1/items/{id} -> 200 OK",
        captured_on=date(2026, 11, 2),
    )
    f1 = Finding(
        finding_id="VAPT-001",
        title="Missing Tenant Ownership Check",
        asset="api.demo.example",
        endpoint="/api/v1/items/{id}",
        parameter="id",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        cvss_score=8.1,
        cwe_id="CWE-639",
        owasp_category="A01:2021",
        summary="Tenant ownership check omitted on synthetic endpoint.",
        remediation="Enforce tenant filter on query.",
        discovered_on=date(2026, 11, 2),
        status=RetestStatus.FIXED,
        evidence=[ev],
    )
    rec = RetestRecord(
        finding_id="VAPT-001",
        retest_date=date(2026, 11, 8),
        previous_status=RetestStatus.OPEN,
        new_status=RetestStatus.FIXED,
        verifier="Shoaib Bin Rashid",
        notes="Confirmed HTTP 403 for cross-tenant request.",
    )
    return AssessmentReport(
        report_id="R-QA-01",
        engagement_name="Synthetic Web & API Security QA",
        target_scope=("api.demo.example",),
        assessment_window="2026-11-01 to 2026-11-08",
        author="Shoaib Bin Rashid",
        generated_on=date(2026, 11, 9),
        findings=[f1],
        retest_records=[rec],
    )


def test_qa_consistency_passes_on_valid_report() -> None:
    report = _valid_report()
    assert run_qa_consistency_checks(report) == []


def test_qa_consistency_catches_cvss_and_severity_mismatch() -> None:
    report = _valid_report()
    report.findings[0].cvss_score = 4.2
    report.findings[0].severity = Severity.MEDIUM
    issues = run_qa_consistency_checks(report)
    codes = {i.code for i in issues}
    assert "CVSS_SCORE_MISMATCH" in codes
    assert "SEVERITY_MISMATCH" in codes


def test_qa_consistency_catches_missing_evidence_and_orphan_retest() -> None:
    report = _valid_report()
    report.findings[0].evidence = []
    report.retest_records.append(
        RetestRecord(
            finding_id="VAPT-999",
            retest_date=date(2026, 11, 9),
            previous_status=RetestStatus.OPEN,
            new_status=RetestStatus.FIXED,
            verifier="QA",
            notes="Orphan retest entry.",
        )
    )
    codes = {i.code for i in run_qa_consistency_checks(report)}
    assert "MISSING_EVIDENCE" in codes
    assert "ORPHAN_RETEST_RECORD" in codes


def test_qa_consistency_catches_duplicate_finding_ids() -> None:
    report = _valid_report()
    report.findings.append(report.findings[0])
    codes = {i.code for i in run_qa_consistency_checks(report)}
    assert "DUPLICATE_ID" in codes


def test_render_markdown_contains_all_sections() -> None:
    md = render_markdown_report(_valid_report())
    assert "# Synthetic Web & API Security QA" in md
    assert "## 1. Executive Summary" in md
    assert "## 2. Technical Findings" in md
    assert "## 3. Remediation & Retest Tracker" in md
    assert "PASS: All CVSS scores" in md


def test_render_pdf_bytes_valid_pdf14_structure() -> None:
    pdf = render_pdf_bytes(_valid_report())
    assert pdf.startswith(b"%PDF-1.4\n")
    assert b"/Type /Catalog" in pdf
    assert b"/Type /Pages" in pdf
    assert b"xref\n" in pdf
    assert b"startxref\n" in pdf
    assert pdf.endswith(b"%%EOF\n")


def test_write_pdf_report_writes_non_empty_file(tmp_path: Path) -> None:
    out_file = tmp_path / "nested" / "report.pdf"
    written = write_pdf_report(_valid_report(), out_file)
    assert written == out_file
    data = out_file.read_bytes()
    assert len(data) > 500
    assert data.startswith(b"%PDF-1.4")
