from pathlib import Path

import pytest

from meddevice_seccheck.cli import main
from meddevice_seccheck.loader import ContextMap, load_grype_findings
from meddevice_seccheck.models import ComponentContext, Finding
from meddevice_seccheck.scoring import exploitability, priority, rank, score_finding

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def findings():
    return {f.vulnerability_id: f for f in load_grype_findings(FIXTURES / "grype_small.json")}


@pytest.fixture
def contexts():
    return ContextMap(FIXTURES / "context_small.toml")


def make_finding(**overrides):
    values = dict(
        vulnerability_id="CVE-X", source_package="pkg", binary_packages=("pkg",),
        installed_version="1", severity="Medium", cvss_base_score=None,
        epss_probability=None, epss_percentile=None, known_exploited=False,
        fix_state="not-fixed", fix_versions=(),
    )
    values.update(overrides)
    return Finding(**values)


LOCAL = ComponentContext("local", 3, "integrity", "")


def test_binary_packages_of_one_source_are_merged(findings):
    merged = findings["CVE-0000-0003"]
    assert merged.source_package == "python3.14"
    assert merged.binary_packages == ("libpython3.14", "python3.14-minimal")
    assert len(findings) == 4


def test_cvss_is_read_from_related_records(findings):
    assert findings["CVE-0000-0001"].cvss_base_score == 5.3


def test_kev_flag_from_grype(findings):
    assert findings["CVE-0000-0004"].known_exploited is True


def test_kev_ids_from_catalog():
    found = load_grype_findings(FIXTURES / "grype_small.json", kev_ids={"CVE-0000-0002"})
    assert {f.vulnerability_id for f in found if f.known_exploited} == {"CVE-0000-0002", "CVE-0000-0004"}


def test_unknown_component_falls_back_to_default(contexts):
    assert contexts.get("does-not-exist").is_default


@pytest.mark.parametrize(
    "percentile, expected",
    [(0.995, 5), (0.96, 4), (0.85, 3), (0.60, 2), (0.10, 1)],
)
def test_epss_percentile_levels(percentile, expected):
    level, _ = exploitability(make_finding(epss_percentile=percentile), LOCAL)
    assert level == expected


def test_cvss_fallback_without_epss():
    level, basis = exploitability(make_finding(cvss_base_score=9.8), LOCAL)
    assert level == 4 and "no EPSS" in basis


def test_unknown_exploitability_is_medium():
    level, _ = exploitability(make_finding(), LOCAL)
    assert level == 3


def test_exposure_adjustment_is_clamped():
    network = ComponentContext("network", 5, "integrity", "")
    not_loaded = ComponentContext("not_loaded", 1, "integrity", "")
    assert exploitability(make_finding(epss_percentile=0.999), network)[0] == 5
    assert exploitability(make_finding(epss_percentile=0.10), not_loaded)[0] == 1


def test_kev_overrides_everything():
    not_loaded = ComponentContext("not_loaded", 1, "integrity", "")
    level, _ = exploitability(make_finding(known_exploited=True, epss_percentile=0.01), not_loaded)
    assert level == 5


@pytest.mark.parametrize("score, expected", [(25, "P1"), (15, "P1"), (14, "P2"), (10, "P2"), (9, "P3"), (5, "P3"), (4, "P4"), (1, "P4")])
def test_priority_thresholds(score, expected):
    assert priority(score) == expected


def test_medium_in_web_server_outranks_high_in_installer(findings, contexts):
    """The core idea: scanner severity alone would put the High finding first."""
    scored = rank([score_finding(f, contexts.get(f.source_package)) for f in findings.values()])
    order = [s.finding.vulnerability_id for s in scored]
    assert order.index("CVE-0000-0001") < order.index("CVE-0000-0002")
    web = next(s for s in scored if s.finding.vulnerability_id == "CVE-0000-0001")
    assert (web.exploitability, web.clinical_impact, web.priority) == (5, 5, "P1")
    assert web.action.startswith("No fix available")


def test_actions(findings, contexts):
    pip = score_finding(findings["CVE-0000-0002"], contexts.get("python-pip"))
    assert pip.action == "Update to 2.0"


def test_cli_writes_reports(tmp_path):
    rc = main([str(FIXTURES / "grype_small.json"), "--context", str(FIXTURES / "context_small.toml"),
               "--out", str(tmp_path), "--name", "demo"])
    assert rc == 0
    csv_text = (tmp_path / "demo.prioritized.csv").read_text()
    assert csv_text.splitlines()[1].startswith("1,P1,25,5,5,CVE-0000-0001")
    md = (tmp_path / "demo.prioritized.md").read_text()
    assert "unknownlib" in md  # listed as unclassified component
