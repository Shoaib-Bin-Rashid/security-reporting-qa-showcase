# Changelog — `security-reporting-qa-showcase`

## [1.0.0] — 2026-12-18

## Security Reporting & QA Showcase (`secqa`) v1.0.0

Initial stable release of the 100% client-sanitized VAPT reporting quality assurance and automated retest verification toolkit.

### Verified Highlights
- **`57/57` pytest checks passing** (GitHub Actions CI green)
- Deterministic CVSS v3.1 vector parser & base-score engine, finding deduplication engine, automated retest state-transition verifier (`FIXED`, `PARTIALLY_FIXED`, `STILL_VULNERABLE`, `REGRESSED`, `BLOCKED`), confidentiality/redaction guard, requirement-mapped POM QA harness, and pure-Python valid `%PDF-1.4` + Markdown executive report generator
- 100% synthetic sanitized examples with zero client or NDA data.
