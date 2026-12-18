# Security Reporting Quality Assurance (QA) Rubric

This rubric defines the objective quality gates enforced by `secqa` before a VAPT report or retest verification update is cleared for release.

## 1. Sanitization & Confidentiality Gate (Blocker)

- Zero raw credentials, cloud access keys, unredacted JWTs, private key blocks, or live bearer tokens in findings, evidence snippets, or retest notes.
- Zero internal client hostnames (`*.corp.internal`, `*.prod.internal`, `*.intranet.local`) or NDA markers in public/sanitized outputs.
- All proof snippets replace sensitive values with `<REDACTED>` or conceptual placeholders.

## 2. CVSS v3.1 Mathematical & Severity Consistency

- Every finding carries a valid `CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...` vector.
- Declared numeric score matches the official FIRST CVSS v3.1 Base Score formula (`roundup_cvss31`) within `0.05`.
- Qualitative severity (`Info`, `Low`, `Medium`, `High`, `Critical`) matches the computed score band (`0.0`, `0.1-3.9`, `4.0-6.9`, `7.0-8.9`, `9.0-10.0`).
- Each finding includes a concise, human-readable severity justification derived directly from the vector metrics.

## 3. Deduplication & Evidence Preservation

- Duplicate findings on the same asset, normalized endpoint template (numeric IDs, UUIDs, and hex IDs collapsed), CWE identifier, and sorted parameter signature merge into a single canonical finding.
- Merging retains the highest severity, earliest discovery date, union of tags, all distinct sanitized evidence artifacts, and a deterministic `DeduplicationAuditEntry`.

## 4. Retest State Integrity & SLA Accountability

- Every post-remediation check transitions deterministically across `OPEN`, `FIXED`, `PARTIALLY_FIXED`, `STILL_VULNERABLE`, `REGRESSED`, and `BLOCKED`.
- A previously `FIXED` finding whose control fails on a subsequent check transitions explicitly to `REGRESSED` rather than silently reverting to `OPEN`.
- Unresolved findings past their severity SLA window (`7/14/30/60/90` calendar days by default) are surfaced in `RetestSummary.sla_breaches`.

## 5. Requirement-to-Test Traceability

- Acceptance and security regression checks follow Page-Object-Model (POM) abstractions and map explicitly to requirement IDs (`REQ-*`) in `TraceabilityMatrix`.
- Report artifacts (Markdown and PDF) pass `run_qa_consistency_checks` with zero defects before publication.
