"""Patient-risk scoring model.

Two independent axes, in line with the FDA premarket cybersecurity guidance
(June 2025, section V.A.2), which asks for security risk to be assessed by
*exploitability* rather than probability, and for its effect on patient
safety to be considered separately:

    exploitability   1-5   how likely and how easily the flaw can be used
    clinical impact  1-5   worst credible consequence for the patient

    risk score = exploitability x clinical impact     (1-25)

All thresholds below are documented assumptions, not validated values.
"""

from __future__ import annotations

from .models import ComponentContext, Finding, ScoredFinding

# EPSS percentile -> exploitability level. The percentile is used rather than
# the raw probability because most probabilities are very small and close
# together; the percentile shows how a CVE ranks against all others.
EPSS_PERCENTILE_LEVELS = [(0.99, 5), (0.95, 4), (0.80, 3), (0.50, 2), (0.0, 1)]

# CVSS base score -> exploitability level, used only when EPSS is missing.
CVSS_LEVELS = [(9.0, 4), (7.0, 3), (4.0, 2), (0.0, 1)]

# Neither EPSS nor CVSS available: assume a middle value rather than "low".
UNKNOWN_LEVEL = 3

# How the component's reachability shifts the exploitability level.
EXPOSURE_ADJUSTMENT = {
    "network": +1,
    "untrusted_input": +1,
    "local": 0,
    "not_loaded": -2,
}

# Risk score -> priority class.
PRIORITY_THRESHOLDS = [(15, "P1"), (10, "P2"), (5, "P3"), (0, "P4")]

PRIORITY_MEANING = {
    "P1": "Act immediately",
    "P2": "Act in the next release",
    "P3": "Plan and monitor",
    "P4": "Accept and monitor",
}


def _level(value: float, table: list[tuple[float, int]]) -> int:
    for threshold, level in table:
        if value >= threshold:
            return level
    return table[-1][1]


def exploitability(finding: Finding, context: ComponentContext) -> tuple[int, str]:
    """Return the exploitability level (1-5) and a short explanation of how it was derived."""
    if finding.known_exploited:
        return 5, "listed in CISA KEV (actively exploited)"

    if finding.epss_percentile is not None:
        base = _level(finding.epss_percentile, EPSS_PERCENTILE_LEVELS)
        basis = f"EPSS percentile {finding.epss_percentile:.0%}"
    elif finding.cvss_base_score is not None:
        base = _level(finding.cvss_base_score, CVSS_LEVELS)
        basis = f"CVSS {finding.cvss_base_score} (no EPSS)"
    else:
        base = UNKNOWN_LEVEL
        basis = "no EPSS or CVSS, assumed medium"

    adjustment = EXPOSURE_ADJUSTMENT[context.exposure]
    level = max(1, min(5, base + adjustment))
    if adjustment:
        basis += f", {context.exposure} {adjustment:+d}"
    return level, basis


def priority(score: int) -> str:
    for threshold, label in PRIORITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "P4"


def recommended_action(finding: Finding, prio: str) -> str:
    """Patch if a fix exists; otherwise compensating controls for high priorities."""
    if finding.fix_state == "fixed" and finding.fix_versions:
        return f"Update to {finding.fix_versions[0]}"
    if prio in ("P1", "P2"):
        return "No fix available: apply compensating controls"
    if finding.fix_state == "wont-fix":
        return "Vendor will not fix: document and monitor"
    return "Monitor for a fix"


def score_finding(finding: Finding, context: ComponentContext) -> ScoredFinding:
    expl, basis = exploitability(finding, context)
    score = expl * context.clinical_impact
    prio = priority(score)
    notes = []
    if context.is_default:
        notes.append("component not classified, default context used")
    return ScoredFinding(
        finding=finding,
        context=context,
        exploitability=expl,
        exploitability_basis=basis,
        clinical_impact=context.clinical_impact,
        risk_score=score,
        priority=prio,
        action=recommended_action(finding, prio),
        notes=notes,
    )


def rank(scored: list[ScoredFinding]) -> list[ScoredFinding]:
    """Sort by risk score, then exploitability, then EPSS, then ID for a stable order."""
    return sorted(
        scored,
        key=lambda s: (
            -s.risk_score,
            -s.exploitability,
            -(s.finding.epss_percentile or 0.0),
            s.finding.vulnerability_id,
            s.finding.source_package,
        ),
    )
