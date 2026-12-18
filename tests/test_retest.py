"""Tests for automated retest state transitions and SLA compliance tracking."""

from __future__ import annotations

from datetime import date

import pytest

from secqa.models import Finding, RetestStatus, Severity
from secqa.retest import ProbeObservation, RetestEngine, SLAPolicy


def _make_finding(
    fid: str = "F-1",
    severity: Severity = Severity.HIGH,
    discovered_on: date = date(2026, 11, 1),
    status: RetestStatus = RetestStatus.OPEN,
) -> Finding:
    return Finding(
        finding_id=fid,
        title="Synthetic Retest Finding",
        asset="api.demo.example",
        endpoint="/api/v1/orders/{id}",
        parameter="order_id",
        severity=severity,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        cvss_score=8.1,
        cwe_id="CWE-639",
        owasp_category="A01:2021",
        summary="Synthetic summary.",
        remediation="Synthetic remediation.",
        discovered_on=discovered_on,
        status=status,
    )


def test_transition_open_to_fixed() -> None:
    engine = RetestEngine()
    finding = _make_finding()
    obs = ProbeObservation(
        finding_id="F-1",
        probe_date=date(2026, 11, 5),
        verifier="QA Engineer",
        environment_reachable=True,
        control_enforced=True,
        residual_issue_detected=False,
    )
    tx = engine.evaluate_probe(finding, obs)
    assert tx.previous_status == RetestStatus.OPEN
    assert tx.new_status == RetestStatus.FIXED
    assert finding.status == RetestStatus.FIXED


def test_transition_open_to_partially_fixed() -> None:
    engine = RetestEngine()
    finding = _make_finding()
    obs = ProbeObservation(
        finding_id="F-1",
        probe_date=date(2026, 11, 5),
        verifier="QA Engineer",
        environment_reachable=True,
        control_enforced=True,
        residual_issue_detected=True,
        notes="Primary route fixed, secondary export still pending.",
    )
    tx = engine.evaluate_probe(finding, obs)
    assert tx.new_status == RetestStatus.PARTIALLY_FIXED


def test_transition_open_to_still_vulnerable() -> None:
    engine = RetestEngine()
    finding = _make_finding()
    obs = ProbeObservation(
        finding_id="F-1",
        probe_date=date(2026, 11, 5),
        verifier="QA Engineer",
        environment_reachable=True,
        control_enforced=False,
    )
    tx = engine.evaluate_probe(finding, obs)
    assert tx.new_status == RetestStatus.STILL_VULNERABLE


def test_transition_fixed_to_regressed() -> None:
    engine = RetestEngine()
    finding = _make_finding(status=RetestStatus.FIXED)
    obs = ProbeObservation(
        finding_id="F-1",
        probe_date=date(2026, 11, 10),
        verifier="QA Engineer",
        environment_reachable=True,
        control_enforced=False,
        notes="Control failed after new release deployment.",
    )
    tx = engine.evaluate_probe(finding, obs)
    assert tx.previous_status == RetestStatus.FIXED
    assert tx.new_status == RetestStatus.REGRESSED


def test_transition_unreachable_environment_is_blocked() -> None:
    engine = RetestEngine()
    finding = _make_finding()
    obs = ProbeObservation(
        finding_id="F-1",
        probe_date=date(2026, 11, 6),
        verifier="QA Engineer",
        environment_reachable=False,
        control_enforced=False,
        notes="Staging maintenance window.",
    )
    tx = engine.evaluate_probe(finding, obs)
    assert tx.new_status == RetestStatus.BLOCKED


def test_mismatched_finding_id_raises() -> None:
    engine = RetestEngine()
    finding = _make_finding(fid="F-1")
    obs = ProbeObservation(
        finding_id="F-999",
        probe_date=date(2026, 11, 6),
        verifier="QA Engineer",
        environment_reachable=True,
        control_enforced=True,
    )
    with pytest.raises(ValueError, match="does not match"):
        engine.evaluate_probe(finding, obs)


def test_sla_breach_detected_for_overdue_open_finding() -> None:
    engine = RetestEngine(SLAPolicy(high_days=14))
    overdue = _make_finding(fid="F-OVERDUE", discovered_on=date(2026, 11, 1), status=RetestStatus.OPEN)
    sla = engine.check_sla(overdue, as_of=date(2026, 11, 20))
    assert sla.elapsed_days == 19
    assert sla.allowed_days == 14
    assert not sla.within_sla


def test_summarize_counts_statuses_and_ignores_fixed_for_sla_breach() -> None:
    engine = RetestEngine(SLAPolicy(high_days=7))
    f_fixed = _make_finding(fid="F-1", discovered_on=date(2026, 11, 1), status=RetestStatus.FIXED)
    f_open = _make_finding(fid="F-2", discovered_on=date(2026, 11, 1), status=RetestStatus.STILL_VULNERABLE)
    summary = engine.summarize([f_fixed, f_open], as_of=date(2026, 11, 20))
    assert summary.total_checked == 2
    assert summary.status_counts[RetestStatus.FIXED] == 1
    assert summary.status_counts[RetestStatus.STILL_VULNERABLE] == 1
    assert [b.finding_id for b in summary.sla_breaches] == ["F-2"]
