# Patient-Risk Prioritization: Method

## Problem

Scanner severity (CVSS) describes the technical worst case of a vulnerability in a generic IT system.
It does not say whether a patient can be harmed. In the Orthanc scan, 96% of matches are rated Medium (see [`vulnerability-scan.md`](vulnerability-scan.md)), so a severity-sorted list gives almost no guidance on what to fix first.

## Regulatory basis

- **FDA, "Cybersecurity in Medical Devices: Quality System Considerations and Content of Premarket Submissions" (final guidance, 27 June 2025), section V.A.2:** security risk assessment should "focus on exploitability", a non-probabilistic approach, kept separate from but linked to safety risk management. The same section states that vulnerabilities in CISA's Known Exploited Vulnerabilities (KEV) catalog should be designed out of the device.
- **MITRE, "Rubric for Applying CVSS to Medical Devices"**, developed under contract to FDA and qualified by FDA as a Medical Device Development Tool (MDDT) on 20 October 2020. It adapts CVSS scoring to the clinical context. This project follows the same idea (clinical context changes the rating) but uses its own, simpler scheme; it is **not** an implementation of the rubric.
- **ISO 14971** risk matrix logic: risk is assessed from two independent dimensions, combined in a matrix.

## Model

Each finding is one vulnerability in one *source* package. Grype matches on binary packages are merged first, because one source package is often split into several binary packages that share the same vulnerabilities (565 matches become 200 findings).

### Axis 1: Exploitability (1-5)

1. **Base level from EPSS percentile** (Exploit Prediction Scoring System, FIRST.org): >= 99% -> 5, >= 95% -> 4, >= 80% -> 3, >= 50% -> 2, else 1.
   The percentile is used instead of the raw probability because most probabilities are tiny and close together.
2. **Fallback:** without EPSS, CVSS base score (>= 9.0 -> 4, >= 7.0 -> 3, >= 4.0 -> 2, else 1). Without either, level 3 ("unknown" is not treated as "low").
3. **Exposure adjustment** from the component context: `network` +1, `untrusted_input` +1, `local` 0, `not_loaded` -2. Result clamped to 1-5.
4. **CISA KEV override:** a vulnerability known to be actively exploited is always level 5.

### Axis 2: Clinical impact (1-5)

Taken from [`config/component_context.toml`](../config/component_context.toml), which records for each source package the worst credible consequence for the patient:

| Level | Meaning |
|---|---|
| 5 | Wrong or manipulated diagnostic data (misdiagnosis) |
| 4 | Loss of image availability (delayed treatment) or broad server compromise |
| 3 | Exposure of patient data (privacy harm), no direct physical harm |
| 2 | Limited effect on the medical function |
| 1 | No credible effect on the medical function |

Every entry has a written rationale. These are **expert assumptions for this case study**, not measurements.

### Risk score and priority

`risk score = exploitability x clinical impact` (1-25)

| Score | Priority | Meaning |
|---|---|---|
| 15-25 | P1 | Act immediately |
| 10-14 | P2 | Act in the next release |
| 5-9 | P3 | Plan and monitor |
| 1-4 | P4 | Accept and monitor |

### Recommended action

- Fix available -> update to the fixed version.
- No fix and P1/P2 -> compensating controls (e.g. network segmentation, authentication, disabling the affected feature).
- Vendor will not fix -> document and monitor; otherwise monitor for a fix.

## Usage

```bash
pip install -e ".[dev]"
meddevice-seccheck scans/orthanc-26.12.0.grype.json \
    --context config/component_context.toml --out results/
# optional: --kev known_exploited_vulnerabilities.json  (CISA KEV catalog)
pytest
```

## Limitations

- **Impact is assigned per component, not per vulnerability.** A denial-of-service bug and a memory-corruption bug in the same image decoder get the same clinical impact. Using the CWE or the CVSS impact metrics of each vulnerability would refine this.
- **Thresholds and weights are not validated.** They are documented, reasoned choices and can be changed in one place (`scoring.py`).
- **Reachability is assumed, not verified.** Whether Orthanc actually loads a given library at runtime has not yet been checked (e.g. with `ldd` on the running container).
- **KEV data:** the scan data contains no KEV flags. The CISA catalog can be passed with `--kev`; it was not available in the environment where the first results were produced.
- **Coverage gap:** Orthanc's own code is not in the SBOM (see [`sbom.md`](sbom.md)).
