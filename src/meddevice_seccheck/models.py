"""Data structures shared by the loader, the scoring model and the reports."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    """One vulnerability affecting one source package.

    Grype reports a match per *binary* package. One source package (for
    example ``python3.14``) is often split into several binary packages that
    all share the same vulnerabilities. We merge them into one finding so
    that the same problem is not counted several times.
    """

    vulnerability_id: str
    source_package: str
    binary_packages: tuple[str, ...]
    installed_version: str
    severity: str
    cvss_base_score: float | None
    epss_probability: float | None
    epss_percentile: float | None
    known_exploited: bool
    fix_state: str
    fix_versions: tuple[str, ...]


@dataclass(frozen=True)
class ComponentContext:
    """Expert assumptions about one source package (see config/component_context.toml)."""

    exposure: str
    clinical_impact: int
    affected_property: str
    rationale: str
    is_default: bool = False


@dataclass(frozen=True)
class ScoredFinding:
    """A finding together with its patient-risk assessment."""

    finding: Finding
    context: ComponentContext
    exploitability: int
    exploitability_basis: str
    clinical_impact: int
    risk_score: int
    priority: str
    action: str
    notes: list[str] = field(default_factory=list)
