# Embedded Components: Closing the SBOM Gap

## Why

The package-based SBOM ([`sbom.md`](sbom.md)) lists what the Ubuntu package manager knows. The [triage](triage/p1-triage.md) showed that Orthanc's most exposed functions do not use those packages: they run on code **compiled into the Orthanc binary and its plugins**. This step identifies that code, adds it to a supplementary SBOM and scans it.

## Identification

[`scripts/find_embedded_components.sh`](../scripts/find_embedded_components.sh) reads build paths and version strings left in the binaries:

| Component | Version | Compiled into | Evidence | Role |
|---|---|---|---|---|
| CivetWeb | 1.16 (+ Orthanc patch) | `Orthanc` | `/build/civetweb-1.16/`, `civetweb-1.16.patch` | HTTP server: REST API, web UI |
| OpenSSL | 3.5.9 | `Orthanc` | `OpenSSL 3.5.9 29 Sep 2026`, `/build/openssl-3.5.9/` | TLS for HTTPS, DICOM TLS, outgoing HTTPS |
| DCMTK | 3.7.1 | `Orthanc` | `/build/dcmtk-3.7.1/` | DICOM network protocol, file parsing, transcoding |
| curl | 8.17.0 | `Orthanc` | `/build/curl-8.17.0/`, `curl_easy_*` | HTTP client (peers, DICOMweb client) |
| GDCM | 3.2.7 | `libOrthancGdcm.so` (enabled by default) | version string `3.2.7` | Image codecs |
| OpenJPEG | 2.3.0 | inside GDCM | version string next to OpenJPEG error messages, `gdcmopenjp2_*` symbols | JPEG 2000 decoding |

Supplementary SBOM: [`sbom/orthanc-26.12.0.embedded.cdx.json`](../sbom/orthanc-26.12.0.embedded.cdx.json) (CycloneDX 1.6, with CPEs so scanners can match by name and version).

Confidence: version strings and build paths are strong but indirect evidence. Vendors can backport fixes without changing the version (see CivetWeb below), so version-based matching can over-report.

## Scan results

Grype 0.124.0, database built 2026-12-21: **61 matches** ([`scans/orthanc-26.12.0.embedded.grype.tsv`](../scans/orthanc-26.12.0.embedded.grype.tsv)).

| Component | Matches | Critical | High | Medium | Fix available |
|---|---|---|---|---|---|
| OpenJPEG 2.3.0 | 26 | 3 | 10 | 13 | for 9 (in 2.3.1 / 2.4.0) |
| curl 8.17.0 | 16 | 8 | 7 | 1 | all, in 8.21.0 |
| OpenSSL 3.5.9 | 14 | 0 | 9 | 5 | all, in 3.5.10 |
| CivetWeb 1.16 | 3 | 0 | 2 | 1 | none listed |
| DCMTK 3.7.1 | 2 | 0 | 1 | 1 | none listed |
| GDCM 3.2.7 | 0 | – | – | – | – |

The first scan of the Ubuntu packages found no Critical findings at all. The code Orthanc actually runs has 11.

## Assessment

Reachability is judged against the default configuration and the [threat model](threat-model/README.md).

### OpenJPEG 2.3.0 in GDCM — **the most relevant finding of the project**

OpenJPEG 2.3.0 dates from 2017–2018. The 26 matches split by where the flawed code lives:

| Group | Matches | Reachable in Orthanc? |
|---|---|---|
| Command-line tools and other libraries (`jp3d`, `jpwl`, `mj2`, `openmj2`, `opj_decompress`, `convert.c`, `color.c`) | 13 | No: GDCM bundles only the `openjp2` library |
| `openjp2` **encoder** | 10 | Only if images are transcoded *to* JPEG 2000 with GDCM (not default) |
| `openjp2` **decoder** | **3** | **Yes**: CVE-2020-6851 (heap overflow, CVSS 7.5, EPSS 93rd percentile), CVE-2018-20847 (integer overflow in tile parameters), CVE-2019-6988 (excessive allocation) |

The decoder runs on every JPEG 2000 image that Orthanc renders through GDCM. JPEG 2000 is a standard DICOM transfer syntax, and by default Orthanc accepts C-STORE from **unknown senders** (threat T01). An attacker on the hospital network can therefore deliver a crafted image without credentials; decoding happens when a preview is generated.

- Exploitability 5 (unauthenticated, network, high EPSS) × clinical impact 4–5 (server crash = images unavailable; memory corruption in the imaging pipeline) → **P1**.
- Status: **under investigation (presumed affected)**. GDCM may carry fixes that do not change the version string; this was not verified against the GDCM source.
- Mitigation now: M01 (accept DICOM only from known modalities), M04 (segmentation). Product fix: update the OpenJPEG copy in GDCM, or switch the GDCM plugin to a current system OpenJPEG.
- Recommended: report to the Orthanc maintainers through their security contact (coordinated disclosure).

### CivetWeb 1.16 — scanner false positive caught by checking the vendor patch

- **CVE-2025-55763** (buffer overflow in request handling, CVSS 7.5, remote, no authentication): the scanner reports "no fix". The Orthanc project added a patch for this CVE to its embedded CivetWeb on 23 Sep 2025 (changeset `a80c704e8594`, comment "Start of patch for CVE-2025-55763"). → **fixed** (backport).
- CVE-2026-135690: requires HTTP/2, which is not compiled in → not affected.
- CVE-2026-5789: Windows service path → not affected.

### DCMTK 3.7.1

Both findings (CVE-2026-133168 heap overflow, CVE-2026-133167 integer overflow) are in the **JPEG encoder** (`djcodece.cc`, `DJCodecEncoder`). They are reachable when Orthanc transcodes an image to JPEG with DCMTK, e.g. on an authenticated REST request or with ingest transcoding configured (not default). No fix listed. → **under investigation**, conditional exposure, P2.

### curl 8.17.0

All 16 are fixed in 8.21.0. Most need features Orthanc is unlikely to use (SASL, `.netrc`, cookies, WebSocket, HTTP/3, SCP/SFTP, the curl command-line tool). Relevant to Orthanc's HTTP client: connection reuse across different TLS / client-certificate settings (CVE-2026-8932, CVE-2026-11564) and proxy credential handling (CVE-2026-9079, CVE-2026-8927) when peers or a proxy are configured. All require a malicious or impersonated remote server. → **update** (P3).

### OpenSSL 3.5.9

All 14 are fixed in 3.5.10. They concern QUIC, DTLS, CMS/PKCS#7, AES-(GCM-)SIV, DANE and Suite B, none of which Orthanc's HTTPS, DICOM TLS or HTTP client use in the default configuration. → **not reachable as far as can be determined; update** (P4).

## Summary

| | Package SBOM (Ubuntu) | Embedded components |
|---|---|---|
| Matches | 565 | 61 |
| Critical | 0 | 11 |
| Confirmed or presumed relevant after triage | 1 (curl package) | 3 decoder CVEs in OpenJPEG 2.3.0 (+ DCMTK conditional) |
| Visible to a standard image scan | yes | **no** |

**Lesson:** the vulnerabilities that matter most for this device are in code that a standard container scan does not see. A credible SBOM for medical device software must include statically linked and vendored components (FDA guidance §V.A.4: document *all* software components), and version matching must be checked against vendor patches.
