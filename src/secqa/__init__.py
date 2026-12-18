"""secqa: Security Reporting QA, CVSS v3.1, Deduplication, Retest & QA Harness."""

from secqa.cvss import (
    CVSSResult,
    calculate_base_score,
    explain_severity,
    parse_vector,
    severity_from_score,
)
from secqa.deduplicator import (
    DeduplicationAuditEntry,
    DeduplicationResult,
    deduplicate_findings,
    normalize_endpoint,
)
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
from secqa.qa_harness import (
    CheckResult,
    MockDriver,
    QASuiteRunner,
    RequirementCheck,
    TraceabilityMatrix,
    build_default_qa_checks,
)
from secqa.report_generator import (
    QAConsistencyIssue,
    render_markdown_report,
    render_pdf_bytes,
    run_qa_consistency_checks,
    write_pdf_report,
)
from secqa.retest import (
    ProbeObservation,
    RetestEngine,
    RetestTransition,
    SLACheckResult,
    SLAPolicy,
)

__all__ = [
    "AssessmentReport",
    "CVSSResult",
    "CheckResult",
    "DeduplicationAuditEntry",
    "DeduplicationResult",
    "EvidenceItem",
    "Finding",
    "MockDriver",
    "ProbeObservation",
    "QAConsistencyIssue",
    "QASuiteRunner",
    "RequirementCheck",
    "RetestEngine",
    "RetestRecord",
    "RetestStatus",
    "RetestTransition",
    "SLACheckResult",
    "SLAPolicy",
    "SanitizationError",
    "Severity",
    "TraceabilityMatrix",
    "build_default_qa_checks",
    "calculate_base_score",
    "deduplicate_findings",
    "explain_severity",
    "normalize_endpoint",
    "parse_vector",
    "render_markdown_report",
    "render_pdf_bytes",
    "run_qa_consistency_checks",
    "severity_from_score",
    "validate_sanitization",
    "write_pdf_report",
]
