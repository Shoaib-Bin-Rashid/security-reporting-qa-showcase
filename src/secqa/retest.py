"""Automated retest verification engine with deterministic state transitions and SLA tracking."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from secqa.models import Finding, RetestRecord, RetestStatus, Severity


@dataclass(frozen=True)
class ProbeObservation:
    """Outcome of executing a post-remediation verification check."""

    finding_id: str
    probe_date: date
    verifier: str
    environment_reachable: bool
    control_enforced: bool
    residual_issue_detected: bool = False
    notes: str = "Post-remediation verification completed."


@dataclass(frozen=True)
class RetestTransition:
    """Deterministic state transition produced by evaluating a probe against current status."""

    finding_id: str
    previous_status: RetestStatus
    new_status: RetestStatus
    record: RetestRecord


@dataclass(frozen=True)
class SLAPolicy:
    """Remediation SLA windows in calendar days per severity level."""

    critical_days: int = 7
    high_days: int = 14
    medium_days: int = 30
    low_days: int = 60
    info_days: int = 90

    def days_for(self, severity: Severity) -> int:
        mapping = {
            Severity.CRITICAL: self.critical_days,
            Severity.HIGH: self.high_days,
            Severity.MEDIUM: self.medium_days,
            Severity.LOW: self.low_days,
            Severity.INFO: self.info_days,
        }
        return mapping[severity]


@dataclass(frozen=True)
class SLACheckResult:
    """SLA compliance evaluation for a single finding."""

    finding_id: str
    severity: Severity
    status: RetestStatus
    elapsed_days: int
    allowed_days: int
    within_sla: bool


@dataclass(frozen=True)
class RetestSummary:
    """Aggregate retest metrics across an engagement."""

    total_checked: int
    status_counts: dict[RetestStatus, int]
    sla_breaches: list[SLACheckResult]


class RetestEngine:
    """Evaluates post-remediation probe outcomes and tracks remediation SLAs."""

    def __init__(self, sla_policy: SLAPolicy | None = None) -> None:
        self.sla_policy = sla_policy or SLAPolicy()

    @staticmethod
    def determine_next_status(
        previous_status: RetestStatus, observation: ProbeObservation
    ) -> RetestStatus:
        """Deterministic state machine for remediation verification."""
        if not observation.environment_reachable:
            return RetestStatus.BLOCKED

        if observation.control_enforced and not observation.residual_issue_detected:
            return RetestStatus.FIXED

        if observation.control_enforced and observation.residual_issue_detected:
            return RetestStatus.PARTIALLY_FIXED

        # Control is NOT enforced.
        if previous_status == RetestStatus.FIXED:
            return RetestStatus.REGRESSED
        return RetestStatus.STILL_VULNERABLE

    def evaluate_probe(
        self, finding: Finding, observation: ProbeObservation
    ) -> RetestTransition:
        """Apply a probe observation to a finding and return the transition + immutable record."""
        if observation.finding_id != finding.finding_id:
            raise ValueError(
                f"Observation finding_id '{observation.finding_id}' does not match "
                f"finding '{finding.finding_id}'."
            )
        previous = finding.status
        next_status = self.determine_next_status(previous, observation)
        finding.status = next_status
        record = RetestRecord(
            finding_id=finding.finding_id,
            retest_date=observation.probe_date,
            previous_status=previous,
            new_status=next_status,
            verifier=observation.verifier,
            notes=observation.notes,
        )
        return RetestTransition(
            finding_id=finding.finding_id,
            previous_status=previous,
            new_status=next_status,
            record=record,
        )

    def check_sla(self, finding: Finding, as_of: date) -> SLACheckResult:
        """Check whether a finding is within its severity SLA as of a given date."""
        elapsed = max((as_of - finding.discovered_on).days, 0)
        allowed = self.sla_policy.days_for(finding.severity)
        within_sla = finding.status == RetestStatus.FIXED or elapsed <= allowed
        return SLACheckResult(
            finding_id=finding.finding_id,
            severity=finding.severity,
            status=finding.status,
            elapsed_days=elapsed,
            allowed_days=allowed,
            within_sla=within_sla,
        )

    def summarize(self, findings: list[Finding], as_of: date) -> RetestSummary:
        """Compute status distribution and SLA breaches across findings."""
        counts: dict[RetestStatus, int] = {st: 0 for st in RetestStatus}
        breaches: list[SLACheckResult] = []
        for finding in findings:
            counts[finding.status] += 1
            sla_result = self.check_sla(finding, as_of)
            if not sla_result.within_sla:
                breaches.append(sla_result)
        return RetestSummary(
            total_checked=len(findings),
            status_counts=counts,
            sla_breaches=breaches,
        )
