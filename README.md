# security-reporting-qa-showcase (`secqa`)

A clean, zero-dependency Python package demonstrating VAPT reporting quality assurance, deterministic CVSS v3.1 base scoring, finding deduplication, automated retest state transitions, sanitized Markdown/PDF report generation, and Page-Object-Model (POM) acceptance-test traceability.

> **Sanitization Notice:** All sample findings, endpoints, and reports in this repository are 100% synthetic and contain zero real client or NDA data.

## Package Architecture

| Module | Responsibility |
| --- | --- |
| `src/secqa/models.py` | Strict dataclasses (`Finding`, `EvidenceItem`, `RetestRecord`, `AssessmentReport`), OWASP/CWE validation, and redaction guards (`validate_sanitization`) rejecting raw secrets or internal client markers. |
| `src/secqa/cvss.py` | Deterministic FIRST CVSS v3.1 vector parser, Base Score calculator, severity mapper, and human-readable severity justification generator. |
| `src/secqa/deduplicator.py` | Endpoint normalization (`{id}`, `{uuid}`, `{hex_id}`, sorted query keys) and finding clustering with evidence preservation and audit trail. |
| `src/secqa/retest.py` | Post-remediation verification state machine (`FIXED`, `PARTIALLY_FIXED`, `STILL_VULNERABLE`, `REGRESSED`, `BLOCKED`) and SLA compliance tracking. |
| `src/secqa/report_generator.py` | Executive/technical Markdown renderer, pure-Python multi-page valid PDF 1.4 generator, and automated report QA consistency checker. |
| `src/secqa/qa_harness.py` | Page-Object-Model (POM) abstractions, deterministic `MockDriver`, and 32 requirement-mapped acceptance/security regression checks. |

## Quickstart

```bash
python3 -m pip install -e ".[dev]"
pytest -v
python3 examples/generate_sanitized_sample.py
```

Generated synthetic artifacts:
- `samples/sanitized_vapt_report.md`
- `samples/sanitized_vapt_report.pdf`

## Documentation

- Reporting QA standards and release gates: [`docs/REPORTING_QA_RUBRIC.md`](docs/REPORTING_QA_RUBRIC.md)

## License

MIT License — see [`LICENSE`](LICENSE).
