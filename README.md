# MedDevice-SecCheck

**Patient-risk-based vulnerability prioritization for medical device software.**
Case study: [Orthanc](https://www.orthanc-server.com/), an open-source DICOM server (mini-PACS).

> Status: work in progress. Sections marked *TBD* are filled in as the analysis progresses.

## Problem

Vulnerability scanners rank findings by CVSS, a score that describes technical severity in a generic IT context.
For medical device software, the question that matters is different: *what happens to the patient if this vulnerability is exploited?*
A medium-severity flaw that allows silent modification of diagnostic images can be more dangerous than a critical flaw in an unused component.

## Approach

| Step | What | Tooling | Output |
|---|---|---|---|
| 1 | Define scope, intended use and assumptions | – | [`docs/scope-and-assumptions.md`](docs/scope-and-assumptions.md) |
| 2 | Generate a Software Bill of Materials (SBOM) | Syft | [`docs/sbom.md`](docs/sbom.md), `sbom/` |
| 3 | Scan the SBOM for known vulnerabilities | Grype | [`docs/vulnerability-scan.md`](docs/vulnerability-scan.md), `scans/` |
| 4 | Re-prioritize findings by patient risk instead of CVSS alone | Python (`src/meddevice_seccheck`) | *TBD* |
| 5 | Threat model (STRIDE) with data flow diagram | – | `docs/threat-model/` |
| 6 | Regulatory mapping: EU MDR Annex I, MDCG 2019-16, FDA premarket cybersecurity guidance | – | `docs/regulatory/` |

## Results

*TBD*

## Regulatory context

*TBD* – see `docs/regulatory/`.

## Repository structure

```
.
├── docs/
│   ├── scope-and-assumptions.md   # intended use, system boundary, ethical scope
│   ├── threat-model/              # STRIDE analysis and data flow diagram
│   └── regulatory/                # MDR / MDCG / FDA mapping
├── sbom/                          # generated SBOMs (CycloneDX / SPDX)
├── scans/                         # raw vulnerability scan results
├── scripts/                       # reproducible SBOM and scan commands
├── src/meddevice_seccheck/        # patient-risk prioritization tool
└── tests/
```

## Ethics and scope

All analysis is performed on a local, isolated instance of publicly available open-source software.
No third-party systems, internet-exposed instances or clinical installations are scanned or tested.

## Limitations

- Orthanc is not marketed as a medical device by this project. Its intended use is **assumed** for the purpose of the analysis (see [`docs/scope-and-assumptions.md`](docs/scope-and-assumptions.md)).
- Vulnerability matching via SBOM is limited to known, published vulnerabilities and can produce false positives.

## Future work

- Extend the analysis to the OHIF web viewer as a front end.

## License

[MIT](LICENSE)
