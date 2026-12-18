"""Tests for finding deduplication and endpoint normalization."""

from __future__ import annotations

from datetime import date

from secqa.deduplicator import (
    deduplicate_findings,
    normalize_endpoint,
    normalize_parameter_signature,
)
from secqa.models import EvidenceItem, Finding, Severity


def _mk_finding(
    fid: str,
    endpoint: str,
    parameter: str = "id",
    cwe_id: str = "CWE-639",
    severity: Severity = Severity.HIGH,
    score: float = 8.1,
    discovered: date = date(2026, 11, 2),
    evidence: list[EvidenceItem] | None = None,
    tags: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        finding_id=fid,
        title=f"Finding {fid}",
        asset="api.demo.example",
        endpoint=endpoint,
        parameter=parameter,
        severity=severity,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        cvss_score=score,
        cwe_id=cwe_id,
        owasp_category="A01:2021",
        summary="Synthetic summary.",
        remediation="Synthetic remediation.",
        discovered_on=discovered,
        evidence=evidence or [],
        tags=tags,
    )


def test_normalize_endpoint_collapses_numeric_uuid_and_hex_ids() -> None:
    assert normalize_endpoint("/api/v1/orders/12345/items") == "/api/v1/orders/{id}/items"
    assert (
        normalize_endpoint("/api/v1/users/550e8400-e29b-41d4-a716-446655440000/profile/")
        == "/api/v1/users/{uuid}/profile"
    )
    assert (
        normalize_endpoint("/api/v1/tokens/0123456789abcdef0123456789abcdef")
        == "/api/v1/tokens/{hex_id}"
    )


def test_normalize_endpoint_sorts_query_parameter_keys() -> None:
    assert normalize_endpoint("/Search?z=1&a=2&a=3") == "/search?a&z"


def test_normalize_parameter_signature_sorts_and_dedups() -> None:
    assert normalize_parameter_signature("user_id, account_id, USER_ID") == "account_id,user_id"
    assert normalize_parameter_signature("   ") == "<none>"


def test_deduplicate_clusters_numeric_id_variants_and_preserves_distinct_evidence() -> None:
    ev1 = EvidenceItem("EV-1", "http", "First capture", "GET /invoices/{id} -> 200", date(2026, 11, 2))
    ev2 = EvidenceItem("EV-2", "http", "Second capture", "GET /invoices/{id} (B) -> 200", date(2026, 11, 3))
    f1 = _mk_finding("F-1", "/api/v1/invoices/101", evidence=[ev1], tags=("api",))
    f2 = _mk_finding("F-2", "/api/v1/invoices/202", evidence=[ev2], tags=("tenant",))

    result = deduplicate_findings([f1, f2])
    assert result.input_count == 2
    assert result.duplicate_count == 1
    assert len(result.canonical_findings) == 1
    canonical = result.canonical_findings[0]
    assert canonical.finding_id == "F-1"
    assert len(canonical.evidence) == 2
    assert canonical.tags == ("api", "tenant")
    assert len(result.audit_trail) == 1
    assert result.audit_trail[0].merged_ids == ("F-2",)


def test_deduplicate_prefers_higher_severity_and_earliest_date() -> None:
    f_med = _mk_finding(
        "F-MED", "/api/v1/orders/1", severity=Severity.MEDIUM, score=5.4, discovered=date(2026, 11, 1)
    )
    f_high = _mk_finding(
        "F-HIGH", "/api/v1/orders/2", severity=Severity.HIGH, score=8.1, discovered=date(2026, 11, 4)
    )

    result = deduplicate_findings([f_med, f_high])
    assert len(result.canonical_findings) == 1
    canonical = result.canonical_findings[0]
    assert canonical.finding_id == "F-HIGH"
    assert canonical.discovered_on == date(2026, 11, 1)


def test_deduplicate_keeps_distinct_cwe_separate() -> None:
    f1 = _mk_finding("F-1", "/api/v1/items/1", cwe_id="CWE-639")
    f2 = _mk_finding("F-2", "/api/v1/items/2", cwe_id="CWE-79")
    result = deduplicate_findings([f1, f2])
    assert result.duplicate_count == 0
    assert len(result.canonical_findings) == 2


def test_deduplicate_keeps_distinct_parameters_separate() -> None:
    f1 = _mk_finding("F-1", "/api/v1/search", parameter="query")
    f2 = _mk_finding("F-2", "/api/v1/search", parameter="sort_by")
    result = deduplicate_findings([f1, f2])
    assert len(result.canonical_findings) == 2


def test_deduplicate_removes_identical_evidence_snippets() -> None:
    ev_a = EvidenceItem("EV-A", "http", "Same proof", "GET /x -> 200", date(2026, 11, 2))
    ev_b = EvidenceItem("EV-B", "http", "Duplicate proof", "GET /x -> 200", date(2026, 11, 2))
    f1 = _mk_finding("F-1", "/api/v1/x/1", evidence=[ev_a])
    f2 = _mk_finding("F-2", "/api/v1/x/2", evidence=[ev_b])
    result = deduplicate_findings([f1, f2])
    assert len(result.canonical_findings[0].evidence) == 1
