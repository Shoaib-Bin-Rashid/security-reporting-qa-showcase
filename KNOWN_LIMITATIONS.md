# Known Limitations — Security Reporting & QA Showcase

1. **Base CVSS v3.1 Metrics:** Computes CVSS v3.1 Base Scores and severity rationale; Temporal and Environmental metric modifiers are not included in v1.0.0.
2. **Lightweight Pure-Python PDF Layout:** Uses a zero-dependency valid `%PDF-1.4` writer for portability; complex multi-column graphic dashboards require an external layout engine (such as WeasyPrint or ReportLab).
