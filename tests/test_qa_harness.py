"""Tests for POM abstractions and 30+ requirement-mapped acceptance/security QA checks."""

from __future__ import annotations

from secqa.qa_harness import (
    FindingDetailPage,
    LoginPage,
    MockDriver,
    QASuiteRunner,
    ReportDashboardPage,
    RequirementCheck,
    build_default_qa_checks,
)


def test_default_qa_suite_defines_over_thirty_checks() -> None:
    checks = build_default_qa_checks()
    assert len(checks) >= 30
    assert len({c.check_id for c in checks}) == len(checks)


def test_default_qa_suite_passes_100_percent() -> None:
    matrix = QASuiteRunner().run()
    assert matrix.total_checks >= 30
    assert matrix.passed_checks == matrix.total_checks
    assert matrix.pass_rate == 100.0


def test_traceability_matrix_groups_checks_by_requirement() -> None:
    matrix = QASuiteRunner().run()
    grouped = matrix.by_requirement()
    assert "REQ-AUTH-01" in grouped
    assert "REQ-HDR-01" in grouped
    assert "REQ-UI-02" in grouped
    assert len(grouped["REQ-AUTH-01"]) >= 2


def test_pom_end_to_end_authenticated_export_and_retest() -> None:
    driver = MockDriver()
    status = LoginPage(driver).sign_in("qa_reviewer", "valid-test-pass")
    assert status == "authenticated"
    assert ReportDashboardPage(driver).trigger_pdf_export() == "pdf_ready"
    assert FindingDetailPage(driver).verify_retest_badge() == "FIXED"


def test_pom_blocks_unauthenticated_export() -> None:
    driver = MockDriver()
    assert ReportDashboardPage(driver).trigger_pdf_export() == "idle"


def test_custom_failing_check_updates_pass_rate() -> None:
    checks = [
        RequirementCheck("C-1", "REQ-1", "Demo", "Always passes", lambda _d: True),
        RequirementCheck("C-2", "REQ-1", "Demo", "Always fails", lambda _d: False),
    ]
    matrix = QASuiteRunner(checks).run()
    assert matrix.total_checks == 2
    assert matrix.passed_checks == 1
    assert matrix.pass_rate == 50.0
