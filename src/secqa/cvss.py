"""Deterministic CVSS v3.1 Base Score calculator and vector parser."""

from __future__ import annotations

import math
from dataclasses import dataclass

from secqa.models import Severity

# FIRST CVSS v3.1 Base Metric weights.
_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_SCOPE_VALUES = {"U", "C"}
_CIA_WEIGHTS = {"N": 0.00, "L": 0.22, "H": 0.56}

_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_LABELS = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"N": "None", "L": "Low", "H": "High"},
    "I": {"N": "None", "L": "Low", "H": "High"},
    "A": {"N": "None", "L": "Low", "H": "High"},
}


@dataclass(frozen=True)
class CVSSResult:
    """Result of evaluating a CVSS v3.1 Base vector."""

    vector: str
    metrics: dict[str, str]
    impact_subscore: float
    exploitability_subscore: float
    base_score: float
    severity: Severity


def roundup_cvss31(value: float) -> float:
    """Official FIRST CVSS v3.1 Roundup function to one decimal place."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_from_score(score: float) -> Severity:
    """Map a CVSS v3.1 Base Score to a qualitative severity rating."""
    if not (0.0 <= score <= 10.0):
        raise ValueError(f"CVSS score out of range [0.0, 10.0]: {score}")
    if score == 0.0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


def parse_vector(vector: str) -> dict[str, str]:
    """Parse and strictly validate a CVSS:3.1 base vector string."""
    cleaned = vector.strip()
    if not cleaned.startswith("CVSS:3.1/"):
        raise ValueError(f"Vector must begin with 'CVSS:3.1/': '{vector}'")

    parts = cleaned.split("/")[1:]
    if len(parts) != len(_METRIC_ORDER):
        raise ValueError(
            f"Expected {len(_METRIC_ORDER)} base metrics, found {len(parts)} in '{vector}'"
        )

    metrics: dict[str, str] = {}
    for expected_key, token in zip(_METRIC_ORDER, parts):
        if ":" not in token:
            raise ValueError(f"Malformed metric token '{token}' in vector '{vector}'")
        key, val = token.split(":", 1)
        if key != expected_key:
            raise ValueError(
                f"Expected metric '{expected_key}' at position, got '{key}' in '{vector}'"
            )
        if val not in _LABELS[key]:
            raise ValueError(f"Invalid value '{val}' for metric '{key}' in '{vector}'")
        metrics[key] = val

    return metrics


def calculate_base_score(vector: str) -> CVSSResult:
    """Compute CVSS v3.1 Base Score, subscores, and qualitative severity."""
    metrics = parse_vector(vector)
    av = _AV_WEIGHTS[metrics["AV"]]
    ac = _AC_WEIGHTS[metrics["AC"]]
    scope_changed = metrics["S"] == "C"
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
    ui = _UI_WEIGHTS[metrics["UI"]]
    c = _CIA_WEIGHTS[metrics["C"]]
    i = _CIA_WEIGHTS[metrics["I"]]
    a = _CIA_WEIGHTS[metrics["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif not scope_changed:
        base_score = roundup_cvss31(min(impact + exploitability, 10.0))
    else:
        base_score = roundup_cvss31(min(1.08 * (impact + exploitability), 10.0))

    return CVSSResult(
        vector=vector.strip(),
        metrics=metrics,
        impact_subscore=round(max(impact, 0.0), 2),
        exploitability_subscore=round(exploitability, 2),
        base_score=base_score,
        severity=severity_from_score(base_score),
    )


def explain_severity(vector: str) -> str:
    """Generate a concise, human-readable severity justification for QA review."""
    result = calculate_base_score(vector)
    m = result.metrics
    reach = _LABELS["AV"][m["AV"]]
    priv = _LABELS["PR"][m["PR"]]
    ui = _LABELS["UI"][m["UI"]]
    scope = _LABELS["S"][m["S"]]
    cia = f"C:{_LABELS['C'][m['C']]}/I:{_LABELS['I'][m['I']]}/A:{_LABELS['A'][m['A']]}"
    return (
        f"{result.severity.value} ({result.base_score:.1f}) — "
        f"{reach} reachability, {priv} privileges, UI {ui}, Scope {scope}, Impact {cia}."
    )
