# Threat Model Part 2: STRIDE Analysis

Builds on [part 1](README.md) (data flow diagram, trust boundaries, assets). Element and data flow IDs (DF1 ...) refer to the diagram there.

## Method

Each element of the data flow diagram is checked against the six STRIDE categories:

| Letter | Threat | Violated property |
|---|---|---|
| S | Spoofing | Authenticity |
| T | Tampering | Integrity |
| R | Repudiation | Non-repudiation / accountability |
| I | Information disclosure | Confidentiality |
| D | Denial of service | Availability |
| E | Elevation of privilege | Authorization |

Following the FDA premarket guidance (section V.A.2), threats are rated by **exploitability**, not probability, and separately by **clinical impact**, using the same 1–5 scales as the [prioritization tool](../prioritization-method.md):

- **Exploitability** — 5: anyone on the hospital network, no credentials, no special tools · 3: needs credentials or specialist knowledge · 1: needs host access or physical access.
- **Clinical impact** — see the asset table in part 1 (5 = misdiagnosis, 4 = delayed treatment, 3 = privacy harm).
- **Risk** = exploitability × clinical impact, mapped to P1–P4 as in the tool (P1 ≥ 15, P2 ≥ 10, P3 ≥ 5).

Ratings assume the **default configuration** of the image (part 1, section 2). They are reasoned estimates, not test results; no penetration testing was performed.

## Threat register

| ID | Element / flow | STRIDE | Threat | Clinical consequence | Expl. | Impact | Risk |
|---|---|---|---|---|---|---|---|
| T01 | DICOM server, DF1/DF2 | S | Any host on the network sends images while claiming to be a modality. C-STORE from unknown senders is accepted by default, and DICOM has no user authentication. | Fake or foreign studies appear in a patient's record → misdiagnosis | 5 | 5 | **P1** (25) |
| T02 | DF1/DF2/DF3 (DICOM in transit) | T | Images are modified in transit (man-in-the-middle); DICOM TLS is not configured by default. | Manipulated image used for diagnosis | 3 | 5 | **P1** (15) |
| T03 | DF1/DF2/DF3 | I | Patient names, IDs and images are read on the network. | Privacy breach | 4 | 3 | **P2** (12) |
| T04 | REST API, DF4/DF6 | S | HTTP Basic credentials are captured on the network (no HTTPS by default) and reused. | Attacker acts as a clinician or admin (see T05, T06) | 4 | 5 | **P1** (20) |
| T05 | REST API, DF4/DF6 → STO, IDX | T | An authenticated (or impersonated) user modifies or deletes studies through the REST API. Default users have full rights; there is no role model in the default setup. | Images changed, deleted or re-assigned → misdiagnosis or missing data | 3 | 5 | **P1** (15) |
| T06 | REST API | E | If Lua execution (`/tools/execute-script`) or file-system writes via the REST API are enabled, an API user can run system commands or overwrite files. Both are **off** by default. | Full server compromise | 2 | 5 | **P2** (10) |
| T07 | HTTP server (CivetWeb) | E / D | A vulnerability in the embedded web server is exploited remotely. Linked scan findings: CVE-2026-135690, CVE-2026-124040, CVE-2026-5789 (no fix available). | Server compromise or outage | 3 | 5 | **P1** (15) |
| T08 | Web UI (Orthanc Explorer 2), DF5 | S / T | Cross-site request forgery or cross-site scripting makes a logged-in radiologist's browser change data. *Not analysed in detail; requires testing.* | Unintended changes to studies | 2 | 5 | **P2** (10) |
| T09 | Image decoding, DF11/DF12 | T / D / E | A crafted DICOM file exploits a flaw in an image decoder (JPEG, JPEG 2000, GDCM) when a preview is rendered. Linked scan findings: P1 items in `libjpeg6b`, `libjpeg-turbo`, `openjpeg2`. | Crash (no images) or, in the worst case, code execution | 4 | 4 | **P1** (16) |
| T10 | DICOM server | D | The archive is flooded with large or many studies from an unknown sender (C-STORE accepted, see T01) until storage is full. | New images cannot be stored → delayed diagnosis | 5 | 4 | **P1** (20) |
| T11 | REST API / HTTP server | D | Expensive requests (e.g. bulk archive downloads, large queries) exhaust CPU or memory. | Slow or unavailable archive | 4 | 4 | **P1** (16) |
| T12 | All flows | R | A user or device denies having sent, changed or deleted a study. The default configuration has no user-level audit trail of changes *(to verify)*; DICOM senders are identified only by AE title, which can be spoofed (T01). | Unclear who changed a diagnostic record; regulatory and liability issue | 4 | 3 | **P2** (12) |
| T13 | File storage (STO) | T | Someone with host or volume access edits DICOM files directly, bypassing Orthanc. | Manipulated images | 1 | 5 | **P3** (5) |
| T14 | Index DB (IDX) | T | The SQLite index is changed or corrupted directly, e.g. by mapping a study to another patient. | Images shown under the wrong patient | 1 | 5 | **P3** (5) |
| T15 | Storage / index | D | Disk failure or corruption without backups; ransomware on the host. | Permanent loss of images | 2 | 4 | **P3** (8) |
| T16 | Storage | I | Images are read from the volume or from backups; storage is not encrypted by Orthanc. | Privacy breach | 1 | 3 | **P4** (3) |
| T17 | Configuration (CFG), DF13 | I / E | Passwords in the configuration file or environment variables are read from the host, from container inspection or from a code repository. | Attacker gains API access (→ T05) | 2 | 5 | **P2** (10) |
| T18 | Supply chain (image) | T | A tampered or outdated container image is deployed (pulled by tag, not by digest). | Any of the above | 2 | 5 | **P2** (10) |

## Summary

| Priority | Threats |
|---|---|
| P1 | T01, T02, T04, T05, T07, T09, T10, T11 |
| P2 | T03, T06, T08, T12, T17, T18 |
| P3 | T13, T14, T15 |
| P4 | T16 |

**Key insight:** the highest risks are **design and configuration** issues (T01, T04, T05, T10), not known CVEs. Patching every finding from the scan would leave all of them open. They are all reachable from inside the hospital network, which is why network segmentation and authentication matter more than for a typical IT application.

## Mitigations

| ID | Control | Addresses | How (Orthanc setting or architecture) |
|---|---|---|---|
| M01 | Only accept DICOM from known modalities | T01, T10 | `DicomAlwaysAllowStore: false`, `DicomAlwaysAllowEcho: false`, per-modality `AllowStore` etc., `DicomCheckModalityHost: true`, `DicomCheckCalledAet: true` |
| M02 | Encrypt DICOM traffic | T02, T03 | DICOM TLS (supported since Orthanc 1.9.0), ideally with client certificates |
| M03 | HTTPS for REST API and web UI | T04, T03 | Built-in HTTPS or a reverse proxy (e.g. nginx) for TLS termination |
| M04 | Network segmentation | T01–T04, T07, T09–T11 | Imaging VLAN; only modalities and workstations may reach ports 4242/8042 |
| M05 | Least privilege for API users | T05, T17 | Separate read-only and admin accounts; authorization plugin for role-based access *(evaluate)* |
| M06 | Keep dangerous features off | T06 | `ExecuteLuaEnabled: false`, `RestApiWriteToFileSystemEnabled: false` (defaults); disable WebDAV if unused |
| M07 | Patch and monitor components | T07, T09 | SBOM + scan per release (this project); apply fixes; compensating controls (M04) where no fix exists |
| M08 | Audit logging | T12, T05 | Access logs at the reverse proxy; log changes and deletions with user identity *(evaluate Orthanc options)* |
| M09 | Resource limits | T10, T11 | Storage quota (`MaximumStorageSize`), container CPU/memory limits, rate limiting at the reverse proxy |
| M10 | Backup and integrity checks | T13–T15 | Regular, tested, offline backups of storage and index |
| M11 | Secret management | T17 | Credentials from a secret store, not committed to files or repositories |
| M12 | Pin and verify images | T18 | Deploy by digest (as done in this project), verify signatures where available |

## Link to the scan and the prioritization

- **T07** and **T09** are the threats behind the P1 findings of the [prioritization](../prioritization-results.md): CivetWeb (network-facing) and the image decoders (process untrusted DICOM content). The threat model confirms that these components sit directly behind trust boundary TB1, which supports the exposure values in [`config/component_context.toml`](../../config/component_context.toml).
- **M04 (segmentation)** is the compensating control the tool recommends for P1 findings without a fix.
- Threats T01, T04, T05, T10 have **no CVE at all** and would be invisible to a scanner. This is the main argument for combining both methods.

## Open points

- Verify HTTPS/DICOM TLS defaults and the index backend in a running container.
- T08 (web UI) and T11 (resource exhaustion) need hands-on testing on the local instance.
- Check what audit information Orthanc can record (T12).
