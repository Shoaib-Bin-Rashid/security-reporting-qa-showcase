# Synthetic Demo Ledger Web & API VAPT QA Report

- **Report ID:** `SECQA-SYNTH-2026-01`
- **Assessment Window:** 2026-11-01 to 2026-11-14 (Synthetic Staging)
- **Author:** Shoaib Bin Rashid
- **Generated On:** 2026-11-15
- **Sanitized Target Scope:** api.demo-ledger.example, portal.demo-ledger.example

## 1. Executive Summary

This sanitized security assessment report summarizes 4 verified findings across the in-scope synthetic target environment, along with post-remediation retest status and automated reporting QA verification results.

### Severity Distribution

| Severity | Count |
| --- | ---: |
| Critical | 0 |
| High | 1 |
| Medium | 1 |
| Low | 1 |
| Info | 1 |

## 2. Technical Findings

### VAPT-001: Missing Object-Level Ownership Check on Invoice Export Endpoint

- **Severity:** High (CVSS 8.1)
- **CVSS Justification:** High (8.1) — Network reachability, Low privileges, UI None, Scope Unchanged, Impact C:High/I:High/A:None.
- **Category:** A01:2021 (Broken Access Control) / CWE-639
- **Asset & Endpoint:** `api.demo-ledger.example` -> `/api/v1/invoices/1042/export` (param: `invoice_id`)
- **Status:** `FIXED`
- **Summary:** An authenticated tenant user could request export metadata for another tenant's invoice record because server-side ownership enforcement was omitted.
- **Remediation:** Enforce tenant ownership scoping in the repository query layer and add automated authorization regression checks for every resource endpoint.
- **Sanitized Evidence:**
  - `EV-001A` (http_summary, 2026-11-02): Cross-tenant request returned HTTP 200 instead of 403 — `GET /api/v1/invoices/{id}/export Authorization: Bearer <REDACTED> -> 200 OK`
  - `EV-001B` (http_summary, 2026-11-03): Second synthetic tenant record confirmed identical authorization gap — `GET /api/v1/invoices/{id}/export (tenant B) -> 200 OK`

### VAPT-002: Insufficient Output Encoding in Portal Filter Echo

- **Severity:** Medium (CVSS 6.1)
- **CVSS Justification:** Medium (6.1) — Network reachability, None privileges, UI Required, Scope Changed, Impact C:Low/I:Low/A:None.
- **Category:** A03:2021 (Injection) / CWE-79
- **Asset & Endpoint:** `portal.demo-ledger.example` -> `/reports/search` (param: `query`)
- **Status:** `PARTIALLY_FIXED`
- **Summary:** User-supplied filter terms were rendered inside an HTML attribute without context-aware escaping, creating client-side markup injection risk.
- **Remediation:** Use framework auto-escaping templates, encode attribute contexts strictly, and maintain a restrictive Content-Security-Policy.
- **Sanitized Evidence:**
  - `EV-002` (dom_audit, 2026-11-04): Unescaped filter attribute confirmed in staging DOM inspection — `GET /reports/search?query=<conceptual_placeholder> -> reflected unescaped`

### VAPT-003: Permissive Cache-Control Header on Account Profile Response

- **Severity:** Low (CVSS 3.7)
- **CVSS Justification:** Low (3.7) — Network reachability, None privileges, UI None, Scope Unchanged, Impact C:Low/I:None/A:None.
- **Category:** A05:2021 (Security Misconfiguration) / CWE-524
- **Asset & Endpoint:** `portal.demo-ledger.example` -> `/api/v1/profile` (param: `none`)
- **Status:** `FIXED`
- **Summary:** Authenticated profile responses omitted 'Cache-Control: no-store', allowing shared or browser caches to retain account metadata longer than intended.
- **Remediation:** Return 'Cache-Control: no-store' and 'Pragma: no-cache' on all authenticated API responses containing user or tenant metadata.
- **Sanitized Evidence:**
  - `EV-003` (header_snapshot, 2026-11-05): Response lacked no-store directive during staging verification — `HTTP/1.1 200 OK | Cache-Control: private, max-age=300`

### VAPT-004: Verbose Framework Banner Exposed in Staging API Gateway

- **Severity:** Info (CVSS 0.0)
- **CVSS Justification:** Info (0.0) — Network reachability, None privileges, UI None, Scope Unchanged, Impact C:None/I:None/A:None.
- **Category:** A05:2021 (Security Misconfiguration) / CWE-200
- **Asset & Endpoint:** `api.demo-ledger.example` -> `/health` (param: `none`)
- **Status:** `OPEN`
- **Summary:** The gateway health endpoint returned an exact server patch version header, which provides unnecessary stack fingerprinting detail.
- **Remediation:** Strip non-essential version headers at the reverse proxy layer.
- **Sanitized Evidence:**
  - `EV-004` (header_snapshot, 2026-11-05): Server banner header observed on /health response — `HTTP/1.1 200 OK | X-Powered-By: DemoGateway/2.4.1`

## 3. Remediation & Retest Tracker

| Finding | Retest Date | Previous | Current | Verifier | Notes |
| --- | --- | --- | --- | --- | --- |
| VAPT-001 | 2026-11-12 | OPEN | FIXED | Shoaib Bin Rashid | Cross-tenant invoice export now returns HTTP 403 with tenant scope check. |
| VAPT-002 | 2026-11-13 | OPEN | PARTIALLY_FIXED | Shoaib Bin Rashid | Primary search view encoded; CSV export filter banner still requires escaping. |
| VAPT-003 | 2026-11-13 | OPEN | FIXED | Shoaib Bin Rashid | Verified Cache-Control: no-store present across authenticated endpoints. |

## 4. Reporting QA Consistency Checks

PASS: All CVSS scores, severity labels, redaction guards, and evidence checks passed.
