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
| 4 | Re-prioritize findings by patient risk instead of CVSS alone | Python (`src/meddevice_seccheck`) | [`docs/prioritization-method.md`](docs/prioritization-method.md), [`docs/prioritization-results.md`](docs/prioritization-results.md) |
| 5 | Threat model (STRIDE) with data flow diagram | Mermaid | [`docs/threat-model/`](docs/threat-model/README.md) |
| 6 | Regulatory mapping: EU MDR Annex I, MDCG 2019-16, FDA premarket cybersecurity guidance | – | [`docs/regulatory/`](docs/regulatory/README.md) |

## Results

*Preliminary, see [`docs/prioritization-results.md`](docs/prioritization-results.md).*

- 565 scanner matches = 200 distinct findings after merging binary packages of the same source package.
- Patient-risk prioritization reduces them to **13 P1 and 4 P2** findings (about 9%).
- The only scanner-High finding (user account tools, no login in the container) drops to the lowest priority; findings in the web server and in image decoders move to the top.
- The [STRIDE threat model](docs/threat-model/stride-analysis.md) identifies 18 threats, 8 rated P1. The most severe ones (any device on the network can store images, credentials sent without TLS) are **configuration and design issues without any CVE**, invisible to a vulnerability scanner.

## Regulatory context

Each artefact is mapped to specific sections of EU MDR Annex I, MDCG 2019-16 Rev. 1 and the FDA premarket cybersecurity guidance (June 2025), with an explicit status of covered, partial or gap: [`docs/regulatory/`](docs/regulatory/README.md).

Main gaps: no residual-risk scoring after mitigations, no user-facing security requirements (IFU), no penetration testing.

## Repository structure

```
.
├── docs/
│   ├── scope-and-assumptions.md   # intended use, system boundary, ethical scope
│   ├── threat-model/              # STRIDE analysis and data flow diagram
│   └── regulatory/                # MDR / MDCG / FDA mapping
├── sbom/                          # generated SBOMs (CycloneDX / SPDX)
├── scans/                         # raw vulnerability scan results
├── config/                        # component context (expert assumptions)
├── results/                       # prioritized findings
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
