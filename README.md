# MedDevice-SecCheck

**Patient-risk-based vulnerability prioritization for medical device software.**
Case study: [Orthanc](https://www.orthanc-server.com/) 26.12.0, an open-source DICOM server (mini-PACS) used to store and distribute diagnostic images in hospitals.

![From 565 scanner matches to 17 patient-relevant priorities](docs/img/prioritization-funnel.png)

## TL;DR

- A vulnerability scanner reports **565 matches** for the Orthanc container image. 96% are rated *Medium*, so severity alone says almost nothing about what to fix first.
- A small Python tool re-ranks the findings by **exploitability × clinical impact**, the approach the FDA premarket cybersecurity guidance (2025) asks for. **17 findings** remain as P1/P2. The only scanner-*High* finding drops to the lowest priority; flaws in the web server and in image decoders, which process every incoming DICOM file, move to the top.
- A **STRIDE threat model** shows that the most severe risks have **no CVE at all**: in the default configuration any device on the hospital network can store images, and credentials travel without TLS. Patching every scanner finding would leave these open.
- **Manual triage with binary evidence** shows that 15 of the 17 top findings do not affect the running server, but that Orthanc's web server, TLS, DICOM toolkit and JPEG 2000 decoder are **compiled-in copies a container scan never sees**. A supplementary SBOM of these components reveals **OpenJPEG 2.3.0 (2018) with three decoder vulnerabilities reachable by any device that can send a DICOM file**.
- All artefacts are mapped to **EU MDR Annex I, MDCG 2019-16 and the FDA guidance**, including an honest list of what is *not* covered.

## Problem

CVSS describes the technical worst case of a vulnerability in a generic IT system. In a medical device, the question that matters is different: *what happens to the patient if this is exploited?* A Medium flaw that lets an attacker alter diagnostic images can matter more than a Critical flaw in a tool that never runs.

## Approach

| Step | What | Tooling | Result |
|---|---|---|---|
| 1 | Scope, assumed intended use, ethical boundary | – | [`docs/scope-and-assumptions.md`](docs/scope-and-assumptions.md) |
| 2 | Software Bill of Materials of the digest-pinned image | Syft 1.58 | [`docs/sbom.md`](docs/sbom.md) · 254 packages, CycloneDX 1.7 |
| 3 | Known-vulnerability scan of the SBOM | Grype 0.124 | [`docs/vulnerability-scan.md`](docs/vulnerability-scan.md) · 565 matches, 194 CVEs |
| 4 | Patient-risk prioritization | Python (`src/meddevice_seccheck`), 25 tests | [method](docs/prioritization-method.md) · [results](docs/prioritization-results.md) |
| 5 | STRIDE threat model with data flow diagram | Mermaid | [part 1: system & DFD](docs/threat-model/README.md) · [part 2: STRIDE](docs/threat-model/stride-analysis.md) |
| 6 | Regulatory mapping | – | [`docs/regulatory/`](docs/regulatory/README.md) |
| 7 | Manual triage of P1/P2 findings with evidence, recorded as VEX | Python, readelf, OpenVEX | [`docs/triage/p1-triage.md`](docs/triage/p1-triage.md) · [`vex/`](vex/orthanc-26.12.0.openvex.json) |
| 8 | Supplementary SBOM and scan of components compiled into Orthanc | strings, CycloneDX, Grype | [`docs/embedded-components.md`](docs/embedded-components.md) · 61 matches, 11 Critical |

## Key findings

| # | Finding | Why it matters |
|---|---|---|
| 1 | Severity is nearly uniform (96% Medium) and 92% of matches have no fix | A severity-sorted list gives no guidance; compensating controls are needed for most findings |
| 2 | 565 matches are 200 distinct issues (e.g. one Python runtime = 7 packages × 30 CVEs) | Raw counts overstate the problem and distort metrics |
| 3 | Patient-risk scoring isolates 13 P1 and 4 P2 findings, all in network-facing components or image decoders | The work list shrinks by ~90% with a documented rationale for every item |
| 4 | Orthanc itself is **not in the SBOM** (built from source, no package metadata) | Image-based SBOMs can miss the medical application entirely, a known weakness of the method |
| 5 | Top threats are design/configuration issues: unauthenticated DICOM store from any host, credentials without TLS, no role model | Invisible to scanners; the image is not *secure by default* in the sense of MDCG 2019-16 |
| 6 | 8 scanner-*Low* findings rank P1 because they sit in JPEG decoders | Partly a model limitation (impact per component, not per CVE); flagged for manual triage, not hidden |
| 7 | Manual triage with binary evidence: of 17 P1/P2 items, **15 not affected, 1 affected, 1 under investigation** | Most flagged packages are installed but never loaded |
| 8 | The web server, TLS, DICOM toolkit and JPEG 2000 decoder Orthanc actually uses are **compiled-in copies not in the SBOM** | The real residual risk is invisible to a standard container scan |
| 9 | The bundled **OpenJPEG 2.3.0** has 3 decoder CVEs (incl. a heap overflow, EPSS 93rd percentile) reachable via unauthenticated DICOM C-STORE | The most relevant finding of the project; mitigation: restrict DICOM senders, update GDCM/OpenJPEG |
| 10 | A scanner-reported CivetWeb overflow (CVE-2025-55763) is already **patched by Orthanc** in its embedded copy | Version-based matching over-reports; vendor patches must be checked |

## How the prioritization works

```
exploitability (1-5)  =  EPSS percentile level  (fallback: CVSS, unknown = 3)
                         + exposure of the component  (network / untrusted input +1, not loaded -2)
                         -> 5 if listed in CISA KEV
clinical impact (1-5) =  worst credible patient consequence of the component
                         (5 misdiagnosis · 4 delayed treatment · 3 privacy harm ...)
risk score            =  exploitability x clinical impact  ->  P1 (>=15) ... P4
```

Clinical impact and exposure come from [`config/component_context.toml`](config/component_context.toml): one reviewed entry per component, each with a written rationale. Details and limitations: [`docs/prioritization-method.md`](docs/prioritization-method.md).

## Reproduce

Requirements: macOS or Linux, Python ≥ 3.11, [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) (`brew install syft grype`). Docker is not needed: the image is read directly from the registry.

```bash
git clone https://github.com/judithlavric/meddevice-seccheck.git
cd meddevice-seccheck
./scripts/generate_sbom.sh            # -> sbom/
./scripts/scan_vulnerabilities.sh     # -> scans/  (results depend on the DB date)
pip install -e ".[dev]"
meddevice-seccheck scans/orthanc-26.12.0.grype.json \
    --context config/component_context.toml --out results/
pytest
```

## Repository structure

```
.
├── config/component_context.toml   # expert assumptions per component (exposure, clinical impact)
├── docs/
│   ├── scope-and-assumptions.md    # intended use, system boundary, ethics
│   ├── sbom.md · vulnerability-scan.md
│   ├── prioritization-method.md · prioritization-results.md
│   ├── threat-model/               # DFD, STRIDE register, mitigations
│   └── regulatory/                 # MDR / MDCG / FDA mapping
├── sbom/                           # CycloneDX SBOM
├── scans/                          # raw Grype results
├── results/                        # prioritized findings (CSV + Markdown)
├── scripts/                        # reproducible SBOM, scan, linkage check and figure generation
├── vex/                            # OpenVEX triage statements
├── src/meddevice_seccheck/         # prioritization tool
└── tests/
```

## Ethics and scope

All analysis was performed on publicly available open-source software, read from the public registry or run locally in isolation. No third-party, internet-exposed or clinical systems were scanned or tested.

## Limitations

- Orthanc's intended use as a medical device is **assumed** for this case study; it is not a statement by the Orthanc project.
- Exposure and clinical impact values are reasoned expert assumptions, not measurements; thresholds are not validated.
- Clinical impact is assigned per component, not per vulnerability.
- Runtime reachability of libraries, HTTPS/TLS defaults and the index backend were not verified in a running container.
- No penetration testing; the threat model ratings are design-level estimates.
- Results are a snapshot of the vulnerability database on 2026-12-21.

## Next steps

- Verify whether GDCM carries backported OpenJPEG fixes; report the finding to the Orthanc maintainers (coordinated disclosure).
- Feed VEX results back into the prioritization tool.
- Verify runtime reachability and configuration defaults in a local container.
- Residual-risk scoring after mitigations; a secure deployment guide (draft IFU content).
- Extend the case study to the OHIF web viewer.

## About

Built as a portfolio project at the intersection of clinical research, medical device regulation (EU MDR, ISO 14155, GCP) and product security.

## License

[MIT](LICENSE)
