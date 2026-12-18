"""Markdown and zero-dependency pure-Python PDF report generator with QA consistency checks."""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from pathlib import Path

from secqa.cvss import calculate_base_score, explain_severity
from secqa.models import (
    OWASP_PARENT_CATEGORIES,
    AssessmentReport,
    Severity,
    validate_all_findings,
)


@dataclass(frozen=True)
class QAConsistencyIssue:
    """Single quality assurance defect detected in a report draft."""

    finding_id: str
    code: str
    message: str


def run_qa_consistency_checks(report: AssessmentReport) -> list[QAConsistencyIssue]:
    """Validate internal consistency of CVSS math, severity labels, evidence, and IDs."""
    issues: list[QAConsistencyIssue] = []
    validate_all_findings(report.findings)

    seen_ids: set[str] = set()
    for finding in report.findings:
        if finding.finding_id in seen_ids:
            issues.append(
                QAConsistencyIssue(
                    finding_id=finding.finding_id,
                    code="DUPLICATE_ID",
                    message=f"Duplicate finding_id '{finding.finding_id}' found in report.",
                )
            )
        seen_ids.add(finding.finding_id)

        try:
            computed = calculate_base_score(finding.cvss_vector)
        except ValueError as exc:
            issues.append(
                QAConsistencyIssue(
                    finding_id=finding.finding_id,
                    code="INVALID_CVSS_VECTOR",
                    message=str(exc),
                )
            )
            continue

        if abs(computed.base_score - finding.cvss_score) > 0.05:
            issues.append(
                QAConsistencyIssue(
                    finding_id=finding.finding_id,
                    code="CVSS_SCORE_MISMATCH",
                    message=(
                        f"Declared score {finding.cvss_score:.1f} differs from "
                        f"vector score {computed.base_score:.1f}."
                    ),
                )
            )
        if computed.severity != finding.severity:
            issues.append(
                QAConsistencyIssue(
                    finding_id=finding.finding_id,
                    code="SEVERITY_MISMATCH",
                    message=(
                        f"Declared severity {finding.severity.value} does not match "
                        f"CVSS rating {computed.severity.value}."
                    ),
                )
            )
        if not finding.evidence:
            issues.append(
                QAConsistencyIssue(
                    finding_id=finding.finding_id,
                    code="MISSING_EVIDENCE",
                    message="Finding has no attached sanitized evidence artifact.",
                )
            )

    known_ids = {f.finding_id for f in report.findings}
    for record in report.retest_records:
        if record.finding_id not in known_ids:
            issues.append(
                QAConsistencyIssue(
                    finding_id=record.finding_id,
                    code="ORPHAN_RETEST_RECORD",
                    message=f"Retest record references unknown finding '{record.finding_id}'.",
                )
            )

    return issues


def render_markdown_report(report: AssessmentReport) -> str:
    """Render a clean executive and technical VAPT report in Markdown."""
    qa_issues = run_qa_consistency_checks(report)
    counts = report.severity_counts()
    ordered = report.findings_by_severity()

    lines: list[str] = [
        f"# {report.engagement_name}",
        "",
        f"- **Report ID:** `{report.report_id}`",
        f"- **Assessment Window:** {report.assessment_window}",
        f"- **Author:** {report.author}",
        f"- **Generated On:** {report.generated_on.isoformat()}",
        f"- **Sanitized Target Scope:** {', '.join(report.target_scope)}",
        "",
        "## 1. Executive Summary",
        "",
        (
            f"This sanitized security assessment report summarizes {len(ordered)} verified "
            "findings across the in-scope synthetic target environment, along with post-remediation "
            "retest status and automated reporting QA verification results."
        ),
        "",
        "### Severity Distribution",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in Severity:
        lines.append(f"| {sev.value} | {counts[sev]} |")

    lines.extend(["", "## 2. Technical Findings", ""])
    for finding in ordered:
        owasp_name = OWASP_PARENT_CATEGORIES.get(finding.owasp_category, "General")
        justification = explain_severity(finding.cvss_vector)
        lines.extend(
            [
                f"### {finding.finding_id}: {finding.title}",
                "",
                f"- **Severity:** {finding.severity.value} (CVSS {finding.cvss_score:.1f})",
                f"- **CVSS Justification:** {justification}",
                f"- **Category:** {finding.owasp_category} ({owasp_name}) / {finding.cwe_id}",
                f"- **Asset & Endpoint:** `{finding.asset}` -> `{finding.endpoint}` (param: `{finding.parameter}`)",
                f"- **Status:** `{finding.status.value}`",
                f"- **Summary:** {finding.summary}",
                f"- **Remediation:** {finding.remediation}",
                "- **Sanitized Evidence:**",
            ]
        )
        for ev in finding.evidence:
            lines.append(
                f"  - `{ev.evidence_id}` ({ev.artifact_type}, {ev.captured_on.isoformat()}): "
                f"{ev.summary} — `{ev.sanitized_snippet}`"
            )
        lines.append("")

    lines.extend(["## 3. Remediation & Retest Tracker", ""])
    if report.retest_records:
        lines.extend(
            [
                "| Finding | Retest Date | Previous | Current | Verifier | Notes |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for rec in report.retest_records:
            lines.append(
                f"| {rec.finding_id} | {rec.retest_date.isoformat()} | "
                f"{rec.previous_status.value} | {rec.new_status.value} | "
                f"{rec.verifier} | {rec.notes} |"
            )
    else:
        lines.append("No retest records logged yet.")

    lines.extend(["", "## 4. Reporting QA Consistency Checks", ""])
    if not qa_issues:
        lines.append("PASS: All CVSS scores, severity labels, redaction guards, and evidence checks passed.")
    else:
        lines.append(f"WARNINGS ({len(qa_issues)}):")
        for issue in qa_issues:
            lines.append(f"- `{issue.finding_id}` [{issue.code}]: {issue.message}")

    lines.append("")
    return "\n".join(lines)


def _pdf_escape(text: str) -> str:
    """Escape text for PDF literal strings using printable ASCII."""
    safe = text.encode("ascii", errors="replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_lines(report: AssessmentReport) -> list[tuple[str, bool]]:
    """Produce wrapped (line_text, is_heading) tuples for PDF pagination."""
    qa_issues = run_qa_consistency_checks(report)
    counts = report.severity_counts()
    ordered = report.findings_by_severity()

    lines: list[tuple[str, bool]] = []

    def add_heading(text: str) -> None:
        lines.append(("", False))
        lines.append((text, True))

    def add_wrapped(text: str, width: int = 86, indent: str = "") -> None:
        for wrapped in textwrap.wrap(text, width=width) or [""]:
            lines.append((f"{indent}{wrapped}", False))

    lines.append((report.engagement_name, True))
    add_wrapped(
        f"Report ID: {report.report_id} | Window: {report.assessment_window} | "
        f"Generated: {report.generated_on.isoformat()}"
    )
    add_wrapped(f"Author: {report.author} | Scope: {', '.join(report.target_scope)}")

    add_heading("1. Executive Summary & Severity Distribution")
    summary_parts = [f"{sev.value}: {counts[sev]}" for sev in Severity]
    add_wrapped("Severity counts — " + " | ".join(summary_parts))

    add_heading("2. Sanitized Technical Findings")
    for finding in ordered:
        lines.append(("", False))
        lines.append(
            (f"{finding.finding_id} [{finding.severity.value} / {finding.cvss_score:.1f}] {finding.title}", True)
        )
        add_wrapped(
            f"Asset: {finding.asset} | Endpoint: {finding.endpoint} | "
            f"Category: {finding.owasp_category} / {finding.cwe_id} | Status: {finding.status.value}",
            indent="  ",
        )
        add_wrapped(f"Summary: {finding.summary}", indent="  ")
        add_wrapped(f"Remediation: {finding.remediation}", indent="  ")
        for ev in finding.evidence:
            add_wrapped(
                f"Evidence {ev.evidence_id} ({ev.artifact_type}): {ev.summary} [{ev.sanitized_snippet}]",
                indent="  ",
            )

    add_heading("3. Remediation & Retest Tracker")
    if report.retest_records:
        for rec in report.retest_records:
            add_wrapped(
                f"{rec.finding_id} ({rec.retest_date.isoformat()}): "
                f"{rec.previous_status.value} -> {rec.new_status.value} by {rec.verifier} ({rec.notes})"
            )
    else:
        add_wrapped("No retest records logged.")

    add_heading("4. Reporting QA Consistency Status")
    if not qa_issues:
        add_wrapped("PASS: Zero QA consistency defects or redaction violations detected.")
    else:
        for issue in qa_issues:
            add_wrapped(f"{issue.finding_id} [{issue.code}]: {issue.message}")

    return lines


def render_pdf_bytes(report: AssessmentReport) -> bytes:
    """Generate a valid, multi-page pure-Python PDF 1.4 document with zero external dependencies."""
    lines = _build_pdf_lines(report)
    lines_per_page = 48
    pages_lines: list[list[tuple[str, bool]]] = [
        lines[i : i + lines_per_page] for i in range(0, len(lines), lines_per_page)
    ] or [[(report.engagement_name, True)]]

    # Object layout:
    # 1: Catalog, 2: Pages, 3: Helvetica Regular, 4: Helvetica Bold
    # For each page p (0-based): page_obj = 5 + 2*p, content_obj = 6 + 2*p
    num_pages = len(pages_lines)
    page_obj_ids = [5 + 2 * i for i in range(num_pages)]

    objects: dict[int, bytes] = {}
    objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[2] = f"<< /Type /Pages /Kids [ {kids} ] /Count {num_pages} >>".encode("ascii")
    objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"

    for idx, page_lines in enumerate(pages_lines):
        page_id = 5 + 2 * idx
        content_id = 6 + 2 * idx

        stream_cmds = ["BT", "50 755 Td"]
        first_line = True
        for text, is_heading in page_lines:
            font = "/F2 11 Tf" if is_heading else "/F1 9 Tf"
            if not first_line:
                stream_cmds.append("0 -14 Td")
            first_line = False
            stream_cmds.append(font)
            stream_cmds.append(f"({_pdf_escape(text)}) Tj")

        # Footer with page number
        stream_cmds.append("ET")
        stream_cmds.append(
            f"BT /F1 8 Tf 50 32 Td (Sanitized QA Report - Page {idx + 1} of {num_pages}) Tj ET"
        )
        stream_bytes = "\n".join(stream_cmds).encode("ascii")

        objects[page_id] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("ascii")
        objects[content_id] = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )

    total_objects = max(objects) + 1
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}

    for obj_id in range(1, total_objects):
        offsets[obj_id] = len(out)
        out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
        out.extend(objects[obj_id])
        out.extend(b"\nendobj\n")

    xref_offset = len(out)
    out.extend(f"xref\n0 {total_objects}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for obj_id in range(1, total_objects):
        out.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {total_objects} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def write_pdf_report(report: AssessmentReport, destination: str | Path) -> Path:
    """Render and write a pure-Python PDF report to disk."""
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render_pdf_bytes(report))
    return path
