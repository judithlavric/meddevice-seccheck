"""Read Grype JSON output and the component context file."""

from __future__ import annotations

import json
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Any

from .models import ComponentContext, Finding

VALID_EXPOSURES = {"network", "untrusted_input", "local", "not_loaded"}
VALID_PROPERTIES = {"integrity", "availability", "confidentiality"}


def _source_package(artifact: dict[str, Any]) -> str:
    """Return the source package name, or the binary name if there is none."""
    upstreams = artifact.get("upstreams") or []
    if upstreams:
        return upstreams[0]["name"]
    return artifact["name"]


def _max_cvss(vulnerability: dict[str, Any], related: list[dict[str, Any]]) -> float | None:
    """Highest CVSS v3/v4 base score from the advisory itself or related records (e.g. NVD)."""
    scores: list[float] = []
    for record in [vulnerability, *related]:
        for cvss in record.get("cvss") or []:
            if not str(cvss.get("version", "")).startswith(("3", "4")):
                continue
            score = (cvss.get("metrics") or {}).get("baseScore")
            if score is not None:
                scores.append(float(score))
    return max(scores) if scores else None


def _epss(vulnerability: dict[str, Any], related: list[dict[str, Any]]) -> tuple[float | None, float | None]:
    """EPSS probability and percentile; the highest value if several are listed."""
    best: tuple[float | None, float | None] = (None, None)
    for record in [vulnerability, *related]:
        for entry in record.get("epss") or []:
            pct = entry.get("percentile")
            if pct is not None and (best[1] is None or pct > best[1]):
                best = (entry.get("epss"), pct)
    return best


def _known_exploited(vulnerability: dict[str, Any], related: list[dict[str, Any]]) -> bool:
    """True if Grype marks the vulnerability as listed in CISA's KEV catalog."""
    return any(record.get("knownExploited") for record in [vulnerability, *related])


def load_grype_findings(path: str | Path, kev_ids: set[str] | None = None) -> list[Finding]:
    """Load Grype JSON output and merge matches per (vulnerability, source package).

    ``kev_ids`` optionally adds CVE IDs from a downloaded CISA KEV catalog,
    for Grype versions or databases that do not carry the KEV flag.
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for match in data.get("matches", []):
        key = (match["vulnerability"]["id"], _source_package(match["artifact"]))
        grouped[key].append(match)

    findings = []
    for (vuln_id, source), matches in grouped.items():
        first = matches[0]
        vuln = first["vulnerability"]
        related = first.get("relatedVulnerabilities") or []
        related_ids = {r.get("id") for r in related}
        epss_prob, epss_pct = _epss(vuln, related)
        kev = _known_exploited(vuln, related)
        if kev_ids and ({vuln_id} | related_ids) & kev_ids:
            kev = True
        findings.append(
            Finding(
                vulnerability_id=vuln_id,
                source_package=source,
                binary_packages=tuple(sorted({m["artifact"]["name"] for m in matches})),
                installed_version=first["artifact"]["version"],
                severity=vuln.get("severity", "Unknown"),
                cvss_base_score=_max_cvss(vuln, related),
                epss_probability=epss_prob,
                epss_percentile=epss_pct,
                known_exploited=kev,
                fix_state=vuln.get("fix", {}).get("state", "unknown"),
                fix_versions=tuple(vuln.get("fix", {}).get("versions") or ()),
            )
        )
    return findings


def load_kev_ids(path: str | Path) -> set[str]:
    """Read CVE IDs from CISA's KEV catalog JSON (known_exploited_vulnerabilities.json)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {entry["cveID"] for entry in data.get("vulnerabilities", [])}


def _parse_context(raw: dict[str, Any], name: str, is_default: bool = False) -> ComponentContext:
    exposure = raw["exposure"]
    impact = int(raw["clinical_impact"])
    prop = raw["affected_property"]
    if exposure not in VALID_EXPOSURES:
        raise ValueError(f"{name}: unknown exposure '{exposure}'")
    if not 1 <= impact <= 5:
        raise ValueError(f"{name}: clinical_impact must be 1-5, got {impact}")
    if prop not in VALID_PROPERTIES:
        raise ValueError(f"{name}: unknown affected_property '{prop}'")
    return ComponentContext(exposure, impact, prop, raw.get("rationale", ""), is_default)


class ContextMap:
    """Look up the component context for a source package, with a default fallback."""

    def __init__(self, path: str | Path):
        with open(path, "rb") as f:
            data = tomllib.load(f)
        self.default = _parse_context(data["default"], "default", is_default=True)
        self.components = {
            name: _parse_context(raw, name) for name, raw in data.get("components", {}).items()
        }

    def get(self, source_package: str) -> ComponentContext:
        return self.components.get(source_package, self.default)
