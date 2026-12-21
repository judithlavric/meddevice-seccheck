# Regulatory Mapping

## Purpose and limits

This document maps the work in this repository to the cybersecurity expectations of the EU and US medical device frameworks.
It shows **which requirement each artefact supports and where gaps remain**.

It is **not** a conformity assessment and not a premarket submission. Orthanc is not marketed as a medical device by this project; its intended use is an assumption (see [`../scope-and-assumptions.md`](../scope-and-assumptions.md)). Many requirements apply to a *manufacturer's processes* (quality system, post-market surveillance), which a single analysis of a third-party product cannot demonstrate. These are marked as gaps rather than glossed over.

Status legend: **Covered** = artefact addresses the requirement for the analysed version · **Partial** = addressed in part, limits stated · **Gap** = not addressed · **N/A** = manufacturer process, outside the scope of this project.

## Sources

| Short name | Document |
|---|---|
| MDR | Regulation (EU) 2017/745 on medical devices, Annex I (General Safety and Performance Requirements, GSPR) |
| MDCG | MDCG 2019-16 Rev. 1, *Guidance on Cybersecurity for medical devices* (December 2019, revised July 2020) |
| FDA | FDA, *Cybersecurity in Medical Devices: Quality System Considerations and Content of Premarket Submissions*, final guidance, 27 June 2025 |
| 524B | Section 524B of the Federal Food, Drug, and Cosmetic Act (requirements for "cyber devices"), as described in FDA section VII |

MDCG 2019-16, Table 1, lists the MDR Annex I sections relevant to cybersecurity: 1, 2, 3, 4, 8, 14.1, 14.2(d), 14.5, 17.1, 17.2, 17.4, 18.8, 22.1, 23.1(g), 23.2(m), 23.4(g) and 23.4(ab). The table below covers those that this project can speak to.

## 1. Risk management

| Requirement | Source | Evidence in this repository | Status |
|---|---|---|---|
| Risk management system; risks reduced as far as possible; benefit-risk | MDR Annex I §1–§4, §8 | Threat register with risk ratings and mitigations ([`stride-analysis.md`](../threat-model/stride-analysis.md)); patient-risk prioritization of known vulnerabilities ([`prioritization-results.md`](../prioritization-results.md)) | **Partial**: security risk analysis done; no full ISO 14971 safety risk file, no benefit-risk analysis |
| Security risk management uses the same elements as safety risk management; security risks with safety impact go into the safety risk assessment | MDCG §3.2, §3.4, Annex IV | Clinical impact axis translates each threat and finding into a patient consequence (misdiagnosis, delayed treatment, privacy harm) | **Covered** (method) / **Partial** (no linked safety risk file) |
| Risk assessment based on **exploitability**, not probability; pre- and post-mitigation scoring | FDA §V.A.2 | Exploitability × clinical impact model in the tool ([`prioritization-method.md`](../prioritization-method.md)) and in the threat register | **Partial**: pre-mitigation scoring only; post-mitigation (residual) scoring missing |
| Vulnerabilities in CISA's KEV catalog should be designed out | FDA §V.A.2 | KEV flag forces exploitability level 5; `--kev` option for the CISA catalog | **Partial**: KEV check implemented; catalog not yet applied to the results |
| Threat modeling across all system elements, with documented assumptions and method | FDA §V.A.1 | Data flow diagram, trust boundaries, assumptions, STRIDE per element ([`threat-model/`](../threat-model/README.md)) | **Covered** for the analysed deployment scenario |
| Interfaces with other devices and networks assessed | FDA §V.A.3; MDR Annex I §14.2(d) | DICOM and HTTP interfaces, entry points and trust boundary TB1 (threat model part 1) | **Covered** |
| Security assessment of unresolved anomalies (consider CWE) | FDA §V.A.5 | – | **N/A** (needs the manufacturer's defect list) |

## 2. Third-party components and SBOM

| Requirement | Source | Evidence in this repository | Status |
|---|---|---|---|
| Document all software components; provide a machine-readable SBOM | FDA §V.A.4; 524B(b)(3) (FDA §VII.C.3); MDCG §4 (SBOM as security information) | CycloneDX 1.7 SBOM of the digest-pinned image ([`sbom.md`](../sbom.md)) | **Partial**: OS and Python packages covered; Orthanc core and plugins missing (documented coverage gap) |
| Identify known vulnerabilities of components | FDA §V.A.4 | Grype scan ([`vulnerability-scan.md`](../vulnerability-scan.md)) | **Covered** for components in the SBOM |
| Plan for unsupported / end-of-life components | FDA §V.A.4; MDCG §3.8 | Grype warning about 3 packages from an end-of-life distribution recorded | **Partial**: noted, not yet analysed |
| Software developed according to the state of the art, including information security | MDR Annex I §17.2 | SBOM, scanning and threat modeling are state-of-the-art practices; image pinned by digest | **Partial**: assesses a product, does not show the development process |

## 3. Security architecture and controls

| Requirement | Source | Evidence in this repository | Status |
|---|---|---|---|
| Protect, as far as possible, against unauthorised access | MDR Annex I §18.8 | Threats T01, T04, T05, T17 and mitigations M01, M03, M05, M11 (STRIDE) | **Partial**: controls identified, not implemented or tested |
| Security controls: authentication, authorization, cryptography, integrity, confidentiality, logging, resiliency, updatability | FDA §V.B.1 | Mitigation table M01–M12 maps to these control categories | **Partial** (design level) |
| Security architecture views (global system, multi-patient harm, updatability, security use cases) | FDA §V.B.2 | Global system view = data flow diagram. Multi-patient harm is visible (one archive serves all patients) but not yet written up as a separate view | **Partial** |
| Secure by default; defence in depth; do not rely only on the operating environment | MDCG §3.1, §4.2 | Default configuration analysed: unknown senders may store images, no TLS by default → **not secure by default** for a clinical deployment; defence-in-depth measures proposed (M01–M04) | **Covered** (finding) |
| Cybersecurity testing incl. penetration testing | FDA §V.C; MDCG §3.7 | Only automated scanning; no penetration testing | **Gap** |

## 4. Information for users

| Requirement | Source | Evidence in this repository | Status |
|---|---|---|---|
| Set out minimum requirements for hardware, IT network characteristics and IT security measures | MDR Annex I §17.4 | Mitigations M01–M04, M09 describe the required network and configuration | **Partial**: content exists, not yet written as user-facing requirements |
| IFU: minimum IT requirements, including protection against unauthorised access | MDR Annex I §23.4(ab); MDCG §4.2 | – | **Gap**: a draft "secure deployment guide" can be derived from the mitigations |
| Cybersecurity labeling, transfer of risks to users | FDA §VI.A | – | **Gap** |

## 5. Lifecycle and post-market

| Requirement | Source | Evidence in this repository | Status |
|---|---|---|---|
| Keep security risk documentation current; assess fielded versions; track patching metrics | FDA §V.A.6 | Scripts make SBOM and scan repeatable per release; database date recorded | **Partial**: one snapshot, no tracking over time |
| Monitor vulnerabilities post-market; vigilance | MDCG §5; 524B(b)(1) | – | **N/A** (manufacturer process); the tooling here is a building block |

## Summary

| Area | Covered | Partial | Gap / N/A |
|---|---|---|---|
| Risk management | Threat modeling, interfaces | Exploitability scoring (no residual risk), KEV, link to safety file | Anomaly assessment |
| SBOM and components | Known-vulnerability identification | SBOM coverage, EOL components | – |
| Architecture and controls | Secure-by-default finding | Controls identified, architecture views | Penetration testing |
| User information | – | Minimum IT requirements | IFU / labeling |
| Lifecycle | – | Repeatable process | Post-market surveillance |

**Most valuable next steps for regulatory completeness:**
1. Residual risk scoring after mitigations (FDA §V.A.2).
2. A secure deployment guide as draft IFU content (MDR Annex I §17.4, §23.4(ab)).
3. Closing the SBOM gap for Orthanc's own components (FDA §V.A.4).

## Note on regulatory change

A revision of the EU medical device regulations has been proposed by the European Commission. This mapping refers to Regulation (EU) 2017/745 as currently in force; section numbers should be re-checked if the revision is adopted.
