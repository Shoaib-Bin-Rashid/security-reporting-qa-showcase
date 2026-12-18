"""Tests for deterministic CVSS v3.1 vector parsing and base score math."""

from __future__ import annotations

import pytest

from secqa.cvss import (
    calculate_base_score,
    explain_severity,
    parse_vector,
    roundup_cvss31,
    severity_from_score,
)
from secqa.models import Severity


@pytest.mark.parametrize(
    ("vector", "expected_score", "expected_severity"),
    [
        # Classic critical network unauthenticated full impact (9.8)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, Severity.CRITICAL),
        # Scope changed maximum (10.0)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, Severity.CRITICAL),
        # Authenticated high confidentiality & integrity (8.1)
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1, Severity.HIGH),
        # Reflected client-side encoding issue (6.1)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, Severity.MEDIUM),
        # High complexity low confidentiality (3.7)
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, Severity.LOW),
        # Zero impact informational (0.0)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, Severity.INFO),
        # Physical access high impact unchanged scope (6.8)
        ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8, Severity.MEDIUM),
        # Local access high privileges scope changed (7.3)
        ("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:L/A:L", 7.3, Severity.HIGH),
    ],
)
def test_calculate_base_score_known_vectors(
    vector: str, expected_score: float, expected_severity: Severity
) -> None:
    res = calculate_base_score(vector)
    assert res.base_score == expected_score
    assert res.severity == expected_severity


def test_parse_vector_extracts_all_metrics() -> None:
    parsed = parse_vector("CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:H/A:N")
    assert parsed == {
        "AV": "A",
        "AC": "H",
        "PR": "L",
        "UI": "R",
        "S": "C",
        "C": "L",
        "I": "H",
        "A": "N",
    }


def test_parse_vector_rejects_wrong_prefix() -> None:
    with pytest.raises(ValueError, match="CVSS:3.1/"):
        parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_parse_vector_rejects_wrong_metric_order() -> None:
    with pytest.raises(ValueError, match="Expected metric"):
        parse_vector("CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_parse_vector_rejects_invalid_metric_value() -> None:
    with pytest.raises(ValueError, match="Invalid value"):
        parse_vector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_parse_vector_rejects_missing_metrics() -> None:
    with pytest.raises(ValueError, match="Expected 8 base metrics"):
        parse_vector("CVSS:3.1/AV:N/AC:L/PR:N")


def test_roundup_cvss31_exact_and_fractional() -> None:
    assert roundup_cvss31(4.0) == 4.0
    assert roundup_cvss31(4.02) == 4.1
    assert roundup_cvss31(4.000001) == 4.0
    assert roundup_cvss31(7.11) == 7.2


def test_severity_from_score_boundaries() -> None:
    assert severity_from_score(0.0) == Severity.INFO
    assert severity_from_score(0.1) == Severity.LOW
    assert severity_from_score(3.9) == Severity.LOW
    assert severity_from_score(4.0) == Severity.MEDIUM
    assert severity_from_score(6.9) == Severity.MEDIUM
    assert severity_from_score(7.0) == Severity.HIGH
    assert severity_from_score(8.9) == Severity.HIGH
    assert severity_from_score(9.0) == Severity.CRITICAL
    assert severity_from_score(10.0) == Severity.CRITICAL


def test_severity_from_score_out_of_range() -> None:
    with pytest.raises(ValueError, match="out of range"):
        severity_from_score(10.5)


def test_explain_severity_contains_metrics_and_score() -> None:
    explanation = explain_severity("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")
    assert "High (8.1)" in explanation
    assert "Network reachability" in explanation
    assert "C:High/I:High/A:None" in explanation
