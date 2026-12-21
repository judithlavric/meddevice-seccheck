# Manual Triage of P1/P2 Findings

The [prioritization](../prioritization-results.md) produced 13 P1 and 4 P2 findings. Each was reviewed by hand against two questions:

1. **Is the vulnerable code present** in what Orthanc actually runs?
2. **Is it in the execution path** of the server in its default configuration?

The outcome is recorded in machine-readable form as **OpenVEX**: [`vex/orthanc-26.12.0.openvex.json`](../../vex/orthanc-26.12.0.openvex.json). VEX (Vulnerability Exploitability eXchange) is the standard way to tell users of an SBOM which listed vulnerabilities actually affect a product, and why.

## Evidence

[`scripts/inspect_linkage.py`](../../scripts/inspect_linkage.py) downloads the digest-pinned image layer by layer (no Docker needed) and lists which shared libraries each Orthanc binary and plugin links against. Output: [`results/linkage-orthanc-26.12.0.txt`](../../results/linkage-orthanc-26.12.0.txt).

Key observations:

| Observation | Consequence |
|---|---|
| Orthanc, its plugins and every library in the image link `libjpeg.so.8` (libjpeg-turbo), never `libjpeg.so.62` | The `libjpeg62` package is installed but not used |
| The system `libopenjp2` is linked only by `libopenslide`, which nothing links | The `libopenjp2-7` package is not in the server's execution path |
| The GDCM plugin (enabled by default) does not link `libopenjp2` but **contains its own bundled OpenJPEG code** | JPEG 2000 decoding uses a copy that is **not in the SBOM** |
| The `libcivetweb1` package is linked only by `libcivetweb-cpp`, which nothing links | The CivetWeb package is not used |
| Orthanc **embeds its own CivetWeb 1.16** (`/build/civetweb-1.16/src/civetweb.c`) without HTTP/2 support | The HTTP/2 CVEs do not apply to the embedded web server either |
| `libcurl` is linked by Orthanc Explorer 2 (enabled by default) and other plugins | curl findings are in the execution path |

## Results

| CVE | Component | Prio before | VEX status | Justification |
|---|---|---|---|---|
| CVE-2018-11212, -11213, -11214, -11813, CVE-2020-14152 | libjpeg62 | P1 | not_affected | Not linked by anything in the image; four of them also concern the `cjpeg`/`djpeg` command-line tools, not the library API |
| CVE-2018-10126 | libjpeg62 | P1 | not_affected | Not linked |
| CVE-2018-10126 | libjpeg-turbo8 | P1 | **under_investigation** | Linked by Orthanc. The CVE names an IJG libjpeg encoder function (`jpeg_fdct_16x16`); not confirmed whether libjpeg-turbo 2.1.5 contains it or whether Orthanc reaches it |
| CVE-2019-6988, CVE-2023-39329 | libopenjp2-7 | P1 | not_affected | Package not in execution path (see bundled copy below) |
| CVE-2023-39328 | libopenjp2-7 | P2 | not_affected | Same |
| CVE-2026-147812 | libopenjp2-7 | P1 | not_affected | Affects the OpenJPIP streaming server, which Orthanc does not run |
| CVE-2026-135690, CVE-2026-124040 | libcivetweb1 | P1 | not_affected | Package unused; embedded CivetWeb built without HTTP/2 (`vulnerable_code_not_present`) |
| CVE-2026-5789 | libcivetweb1 | P2 | not_affected | Windows service configuration issue; image runs on Linux |
| CVE-2026-124333 | libcurl | P1 | **affected** | In execution path (Orthanc Explorer 2); fix available: update to 8.18.0-1ubuntu2.9 |
| CVE-2026-111482 | libcurl | P2 | not_affected | Affects SSH transfers (libssh2); Orthanc uses HTTP(S) only |
| CVE-2026-84785 | OpenSSL | P2 | not_affected | Requires a QUIC server; Orthanc does not use QUIC |

**Summary of 17 triaged statements:** 15 not affected, 1 affected, 1 under investigation, plus 1 new open item (below).

## New finding: invisible bundled components

The triage shifted the risk rather than removing it. The two most exposed functions of Orthanc, the **web server** and **JPEG 2000 decoding**, do not use the Ubuntu packages that the scanner reported. They use **copies compiled into Orthanc and the GDCM plugin**, whose versions do not appear in the SBOM:

| Bundled component | Where | Version | Known vulnerabilities |
|---|---|---|---|
| CivetWeb | `Orthanc` binary | 1.16 (from build path), patched | Not scanned |
| OpenJPEG | `libOrthancGdcm.so` (GDCM 3.2) | unknown | Not scanned; CVE-2019-6988 and CVE-2023-39329 (crafted-image DoS) may apply |

This is the same coverage gap described in [`sbom.md`](../sbom.md), now with concrete consequences: an SBOM-based process would report these CVEs as "not affected" for the package and miss that the code is present elsewhere. Follow-up: the embedded components were added to a supplementary SBOM and scanned, see [`../embedded-components.md`](../embedded-components.md). The bundled OpenJPEG turned out to be version 2.3.0 with three reachable decoder vulnerabilities.

## Lessons

- Of 17 high-priority items, only **one** is confirmed as affecting the running server. Prioritization narrows the list; triage with evidence is what makes it actionable.
- "Installed" is not "used": many base-image packages are never loaded. Slimmer images would remove this noise at the source.
- The real residual risk sits in **bundled code that scanners cannot see**, which supports the FDA expectation (§V.A.4) that manufacturers document all software components, not only those a package manager knows.

## Using the VEX file

Grype can apply VEX statements and hide findings marked `not_affected`:

```bash
grype sbom:sbom/orthanc-26.12.0.cdx.json --vex vex/orthanc-26.12.0.openvex.json
```

*Not yet run against the committed scan; to be verified.*
