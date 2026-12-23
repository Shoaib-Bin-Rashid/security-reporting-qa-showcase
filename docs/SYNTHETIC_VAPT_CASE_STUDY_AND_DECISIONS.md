# Synthetic VAPT Case Study: Severity Assessment & Remediation Verification Decisions

- **Repository:** `security-reporting-qa-showcase` (`src/secqa/cvss.py`, `src/secqa/retest.py`, `src/secqa/qa_harness.py`)
- **Report ID:** `SECQA-SYNTH-2026-01` (100% synthetic staging target `demo-ledger.example`; zero confidential client data)

---

## 1. End-to-End Synthetic Assessment Case Study
Across the synthetic staging target (`api.demo-ledger.example` and `portal.demo-ledger.example`), four representative findings were modeled, redacted, deduplicated, and verified through deterministic QA & retest state transitions (`57/57` pytest checks passing):
- `VAPT-001` (**High — CVSS 8.1**, CWE-639): Missing object-level ownership check on `/api/v1/invoices/{id}/export` allowing cross-tenant metadata access (`200 OK` instead of `403`).
- `VAPT-002` (**Medium — CVSS 6.1**, CWE-79): Unescaped filter attribute echo on `/reports/search?query=...`.
- `VAPT-003` (**Low — CVSS 3.7**, CWE-524): Authenticated `/api/v1/profile` missing `Cache-Control: no-store`.
- `VAPT-004` (**Info — CVSS 0.0**, CWE-200): Verbose `X-Powered-By` banner on `/health`.

---

## 2. Severity Assessment & CVSS Decision Examples (`src/secqa/cvss.py`)
The QA harness rejects severity inflation/deflation by enforcing CVSS v3.1 vector consistency:
- **Why `VAPT-001` (IDOR) is High (`8.1`) and NOT Critical (`9.0+`):**
  - Requires an authenticated low-privilege account (`PR:L`), does not cross security scope (`S:U`), and impacts confidentiality/integrity (`C:H/I:H/A:N`).
  - Under `secqa.cvss`, labeling `8.1` as `Critical` fails automated severity validation (`Critical` requires `>= 9.0`).
- **Why `VAPT-002` (Reflected XSS) is Medium (`6.1`):**
  - Requires user interaction (`UI:R`), changes scope (`S:C`) to the victim's browser origin, and is bounded to `C:L/I:L/A:N`.
- **Why `VAPT-004` (Server Banner) is Info (`0.0`):**
  - Exposes stack metadata without direct exploitability (`C:N/I:N/A:N`); downgrading noisy scanner findings prevents diluting engineering SLA focus.

---

## 3. Remediation Verification & SLA Decision Examples (`src/secqa/retest.py`)
`ProbeObservation` drives deterministic `RetestTransition` outcomes and `SLAPolicy` enforcement (`Critical=7d`, `High=14d`, `Medium=30d`, `Low=60d`, `Info=90d`):
1. **Full Fix (`VAPT-001` -> `FIXED`):** `environment_reachable=True`, `control_enforced=True`, `residual_issue_detected=False` -> transitions `OPEN -> FIXED` within the 14-day High SLA.
2. **Partial Fix (`VAPT-002` -> `PARTIALLY_FIXED`):** Primary `/reports/search` view was escaped (`control_enforced=True`), **but** CSV export filter banner remained unescaped (`residual_issue_detected=True`). Fail-closed retest logic blocks `FIXED` and enforces `PARTIALLY_FIXED` until every sink is verified.
3. **Fail-Closed Unreachable Environment:** If `environment_reachable=False`, `retest.py` never marks a finding `FIXED` (prevents false closure during staging outages).

### Reproduce Locally
```bash
/Users/shoaib/Workspace/hack-the-env/bin/pytest -v tests/
# Verified: 57 passed in 0.04s
```
