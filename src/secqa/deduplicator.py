"""Finding deduplication engine with endpoint normalization and audit trail."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, urlsplit

from secqa.models import EvidenceItem, Finding

_UUID_SEGMENT = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
_NUMERIC_SEGMENT = re.compile(r"^\d+$")
_HEX_ID_SEGMENT = re.compile(r"^[0-9a-f]{16,}$", re.I)


def normalize_endpoint(endpoint: str) -> str:
    """Normalize an endpoint path by replacing dynamic IDs and sorting query keys."""
    raw = endpoint.strip()
    parsed = urlsplit(raw)
    path = parsed.path or raw
    segments = [seg for seg in path.split("/") if seg]
    normalized_segments: list[str] = []
    for seg in segments:
        if _UUID_SEGMENT.match(seg):
            normalized_segments.append("{uuid}")
        elif _NUMERIC_SEGMENT.match(seg):
            normalized_segments.append("{id}")
        elif _HEX_ID_SEGMENT.match(seg):
            normalized_segments.append("{hex_id}")
        else:
            normalized_segments.append(seg.lower())

    norm_path = "/" + "/".join(normalized_segments)
    if parsed.query:
        keys = sorted({k.lower() for k, _ in parse_qsl(parsed.query, keep_blank_values=True)})
        if keys:
            return f"{norm_path}?{'&'.join(keys)}"
    return norm_path


def normalize_parameter_signature(parameter: str) -> str:
    """Normalize comma-separated or single parameter signatures deterministically."""
    parts = [p.strip().lower() for p in parameter.split(",") if p.strip()]
    return ",".join(sorted(set(parts))) or "<none>"


def build_cluster_key(finding: Finding) -> tuple[str, str, str, str]:
    """Build the deduplication cluster key: (asset, norm_endpoint, cwe, param_sig)."""
    return (
        finding.asset.strip().lower(),
        normalize_endpoint(finding.endpoint),
        finding.cwe_id.upper(),
        normalize_parameter_signature(finding.parameter),
    )


@dataclass(frozen=True)
class DeduplicationAuditEntry:
    """Audit record documenting which duplicate findings merged into a canonical finding."""

    canonical_id: str
    merged_ids: tuple[str, ...]
    cluster_key: tuple[str, str, str, str]
    evidence_count_after_merge: int


@dataclass(frozen=True)
class DeduplicationResult:
    """Output of finding deduplication with canonical findings and full audit trail."""

    canonical_findings: list[Finding]
    audit_trail: list[DeduplicationAuditEntry]
    input_count: int
    duplicate_count: int


def _merge_evidence(groups: list[Finding]) -> list[EvidenceItem]:
    seen_ids: set[str] = set()
    seen_snippets: set[tuple[str, str]] = set()
    merged: list[EvidenceItem] = []
    for finding in groups:
        for ev in finding.evidence:
            key = (ev.artifact_type.lower(), ev.sanitized_snippet.strip())
            if ev.evidence_id in seen_ids or key in seen_snippets:
                continue
            seen_ids.add(ev.evidence_id)
            seen_snippets.add(key)
            merged.append(ev)
    return merged


def deduplicate_findings(findings: list[Finding]) -> DeduplicationResult:
    """Cluster duplicate findings while preserving highest severity, tags, and distinct evidence."""
    clusters: dict[tuple[str, str, str, str], list[Finding]] = {}
    for finding in findings:
        key = build_cluster_key(finding)
        clusters.setdefault(key, []).append(finding)

    canonical_findings: list[Finding] = []
    audit_trail: list[DeduplicationAuditEntry] = []
    duplicate_count = 0

    for cluster_key, members in clusters.items():
        # Pick canonical record by highest severity, highest CVSS, earliest discovery, lowest ID.
        ordered = sorted(
            members,
            key=lambda f: (-f.severity.rank, -f.cvss_score, f.discovered_on, f.finding_id),
        )
        primary = ordered[0]
        merged_evidence = _merge_evidence(ordered)
        merged_tags = tuple(sorted({tag for m in ordered for tag in m.tags}))
        earliest_date = min(m.discovered_on for m in ordered)

        canonical = replace(
            primary,
            discovered_on=earliest_date,
            evidence=merged_evidence,
            tags=merged_tags,
        )
        canonical_findings.append(canonical)

        if len(ordered) > 1:
            merged_ids = tuple(m.finding_id for m in ordered[1:])
            duplicate_count += len(merged_ids)
            audit_trail.append(
                DeduplicationAuditEntry(
                    canonical_id=canonical.finding_id,
                    merged_ids=merged_ids,
                    cluster_key=cluster_key,
                    evidence_count_after_merge=len(merged_evidence),
                )
            )

    canonical_findings.sort(key=lambda f: (-f.severity.rank, -f.cvss_score, f.finding_id))
    return DeduplicationResult(
        canonical_findings=canonical_findings,
        audit_trail=audit_trail,
        input_count=len(findings),
        duplicate_count=duplicate_count,
    )
