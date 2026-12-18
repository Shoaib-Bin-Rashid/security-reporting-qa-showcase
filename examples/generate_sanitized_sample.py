"""Generate sanitized synthetic VAPT Markdown and PDF sample reports using secqa."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from secqa.cvss import calculate_base_score
from secqa.deduplicator import deduplicate_findings
from secqa.models import AssessmentReport, EvidenceItem, Finding, RetestStatus
from secqa.report_generator import (
    render_markdown_report,
    run_qa_consistency_checks,
    write_pdf_report,
)
from secqa.retest import ProbeObservation, RetestEngine


def build_synthetic_report() -> AssessmentReport:
    """Build a synthetic, fully sanitized VAPT report showcasing dedup + retest + QA."""
    v1 = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    r1 = calculate_base_score(v1)
    v2 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    r2 = calculate_base_score(v2)
    v3 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
    r3 = calculate_base_score(v3)
    v4 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    r4 = calculate_base_score(v4)

    raw_findings = [
        Finding(
            finding_id="VAPT-001",
            title="Missing Object-Level Ownership Check on Invoice Export Endpoint",
            asset="api.demo-ledger.example",
            endpoint="/api/v1/invoices/1042/export",
            parameter="invoice_id",
            severity=r1.severity,
            cvss_vector=v1,
            cvss_score=r1.base_score,
            cwe_id="CWE-639",
            owasp_category="A01:2021",
            summary=(
                "An authenticated tenant user could request export metadata for another "
                "tenant's invoice record because server-side ownership enforcement was omitted."
            ),
            remediation=(
                "Enforce tenant ownership scoping in the repository query layer and add "
                "automated authorization regression checks for every resource endpoint."
            ),
            discovered_on=date(2026, 11, 2),
            evidence=[
                EvidenceItem(
                    evidence_id="EV-001A",
                    artifact_type="http_summary",
                    summary="Cross-tenant request returned HTTP 200 instead of 403",
                    sanitized_snippet="GET /api/v1/invoices/{id}/export Authorization: Bearer <REDACTED> -> 200 OK",
                    captured_on=date(2026, 11, 2),
                )
            ],
            tags=("api", "access-control"),
        ),
        # Intentional duplicate on a different numeric ID to exercise deduplication.
        Finding(
            finding_id="VAPT-001-DUP",
            title="Missing Object-Level Ownership Check on Invoice Export (Second Record)",
            asset="api.demo-ledger.example",
            endpoint="/api/v1/invoices/2089/export",
            parameter="invoice_id",
            severity=r1.severity,
            cvss_vector=v1,
            cvss_score=r1.base_score,
            cwe_id="CWE-639",
            owasp_category="A01:2021",
            summary="Duplicate observation of missing tenant ownership check on invoice export.",
            remediation="Enforce tenant ownership scoping in the repository query layer.",
            discovered_on=date(2026, 11, 3),
            evidence=[
                EvidenceItem(
                    evidence_id="EV-001B",
                    artifact_type="http_summary",
                    summary="Second synthetic tenant record confirmed identical authorization gap",
                    sanitized_snippet="GET /api/v1/invoices/{id}/export (tenant B) -> 200 OK",
                    captured_on=date(2026, 11, 3),
                )
            ],
            tags=("dedup-verified",),
        ),
        Finding(
            finding_id="VAPT-002",
            title="Insufficient Output Encoding in Portal Filter Echo",
            asset="portal.demo-ledger.example",
            endpoint="/reports/search",
            parameter="query",
            severity=r2.severity,
            cvss_vector=v2,
            cvss_score=r2.base_score,
            cwe_id="CWE-79",
            owasp_category="A03:2021",
            summary=(
                "User-supplied filter terms were rendered inside an HTML attribute without "
                "context-aware escaping, creating client-side markup injection risk."
            ),
            remediation=(
                "Use framework auto-escaping templates, encode attribute contexts strictly, "
                "and maintain a restrictive Content-Security-Policy."
            ),
            discovered_on=date(2026, 11, 4),
            evidence=[
                EvidenceItem(
                    evidence_id="EV-002",
                    artifact_type="dom_audit",
                    summary="Unescaped filter attribute confirmed in staging DOM inspection",
                    sanitized_snippet="GET /reports/search?query=<conceptual_placeholder> -> reflected unescaped",
                    captured_on=date(2026, 11, 4),
                )
            ],
            tags=("web", "encoding"),
        ),
        Finding(
            finding_id="VAPT-003",
            title="Permissive Cache-Control Header on Account Profile Response",
            asset="portal.demo-ledger.example",
            endpoint="/api/v1/profile",
            parameter="none",
            severity=r3.severity,
            cvss_vector=v3,
            cvss_score=r3.base_score,
            cwe_id="CWE-524",
            owasp_category="A05:2021",
            summary=(
                "Authenticated profile responses omitted 'Cache-Control: no-store', allowing "
                "shared or browser caches to retain account metadata longer than intended."
            ),
            remediation=(
                "Return 'Cache-Control: no-store' and 'Pragma: no-cache' on all authenticated "
                "API responses containing user or tenant metadata."
            ),
            discovered_on=date(2026, 11, 5),
            evidence=[
                EvidenceItem(
                    evidence_id="EV-003",
                    artifact_type="header_snapshot",
                    summary="Response lacked no-store directive during staging verification",
                    sanitized_snippet="HTTP/1.1 200 OK | Cache-Control: private, max-age=300",
                    captured_on=date(2026, 11, 5),
                )
            ],
            tags=("headers", "hardening"),
        ),
        Finding(
            finding_id="VAPT-004",
            title="Verbose Framework Banner Exposed in Staging API Gateway",
            asset="api.demo-ledger.example",
            endpoint="/health",
            parameter="none",
            severity=r4.severity,
            cvss_vector=v4,
            cvss_score=r4.base_score,
            cwe_id="CWE-200",
            owasp_category="A05:2021",
            summary=(
                "The gateway health endpoint returned an exact server patch version header, "
                "which provides unnecessary stack fingerprinting detail."
            ),
            remediation="Strip non-essential version headers at the reverse proxy layer.",
            discovered_on=date(2026, 11, 5),
            evidence=[
                EvidenceItem(
                    evidence_id="EV-004",
                    artifact_type="header_snapshot",
                    summary="Server banner header observed on /health response",
                    sanitized_snippet="HTTP/1.1 200 OK | X-Powered-By: DemoGateway/2.4.1",
                    captured_on=date(2026, 11, 5),
                )
            ],
            tags=("informational", "headers"),
        ),
    ]

    dedup = deduplicate_findings(raw_findings)
    findings = dedup.canonical_findings

    engine = RetestEngine()
    retest_records = []
    probes = {
        "VAPT-001": ProbeObservation(
            finding_id="VAPT-001",
            probe_date=date(2026, 11, 12),
            verifier="Shoaib Bin Rashid",
            environment_reachable=True,
            control_enforced=True,
            residual_issue_detected=False,
            notes="Cross-tenant invoice export now returns HTTP 403 with tenant scope check.",
        ),
        "VAPT-002": ProbeObservation(
            finding_id="VAPT-002",
            probe_date=date(2026, 11, 13),
            verifier="Shoaib Bin Rashid",
            environment_reachable=True,
            control_enforced=True,
            residual_issue_detected=True,
            notes="Primary search view encoded; CSV export filter banner still requires escaping.",
        ),
        "VAPT-003": ProbeObservation(
            finding_id="VAPT-003",
            probe_date=date(2026, 11, 13),
            verifier="Shoaib Bin Rashid",
            environment_reachable=True,
            control_enforced=True,
            residual_issue_detected=False,
            notes="Verified Cache-Control: no-store present across authenticated endpoints.",
        ),
    }
    for finding in findings:
        if finding.finding_id in probes:
            transition = engine.evaluate_probe(finding, probes[finding.finding_id])
            retest_records.append(transition.record)

    return AssessmentReport(
        report_id="SECQA-SYNTH-2026-01",
        engagement_name="Synthetic Demo Ledger Web & API VAPT QA Report",
        target_scope=("api.demo-ledger.example", "portal.demo-ledger.example"),
        assessment_window="2026-11-01 to 2026-11-14 (Synthetic Staging)",
        author="Shoaib Bin Rashid",
        generated_on=date(2026, 11, 15),
        findings=findings,
        retest_records=retest_records,
    )


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    samples_dir = repo_root / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)

    report = build_synthetic_report()
    qa_issues = run_qa_consistency_checks(report)
    if qa_issues:
        raise RuntimeError(f"QA consistency check failed: {qa_issues}")

    md_path = samples_dir / "sanitized_vapt_report.md"
    pdf_path = samples_dir / "sanitized_vapt_report.pdf"

    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    write_pdf_report(report, pdf_path)

    print(f"Generated {md_path} ({md_path.stat().st_size} bytes)")
    print(f"Generated {pdf_path} ({pdf_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
