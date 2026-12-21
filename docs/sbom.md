# SBOM: Orthanc 26.12.0

## Why an SBOM

A Software Bill of Materials lists every third-party component shipped with a product.
It is the basis for vulnerability management: a vulnerability can only be assessed if you know the affected component is present.
For medical devices, an SBOM is an explicit expectation of the FDA premarket cybersecurity guidance and of MDCG 2019-16 (see `docs/regulatory/`, *TBD*).

## What was analysed

| Item | Value |
|---|---|
| Image | `docker.io/orthancteam/orthanc:26.12.0` |
| Digest | `sha256:50c85939a9b4f5755d09f298e54cba420ec208cd21a5d95e1cb8adc76f181d86` |
| Platform | `linux/amd64` |
| Base OS | Ubuntu 26.04.1 LTS |
| Tool | Syft 1.58.0 |
| Format | CycloneDX 1.7 (JSON) |
| Output | [`sbom/orthanc-26.12.0.cdx.json`](../sbom/orthanc-26.12.0.cdx.json) |
| Date | 2026-12-21 |

Reproduce with [`scripts/generate_sbom.sh`](../scripts/generate_sbom.sh).

## Results

- **254 packages** catalogued: 250 Debian/Ubuntu packages (`deb`) and 4 Python packages.
- Security-relevant examples: OpenSSL 3.5.5, CivetWeb 1.16 (embedded HTTP server library), Python 3.14.

## Limitation: coverage gap for Orthanc itself

Syft identifies components through package-manager metadata (dpkg, pip, and similar).
The Orthanc server and its plugins in this image are built from source and copied into the image without package metadata.
They therefore **do not appear as packages in the SBOM**. The same applies to libraries bundled under `/opt/orthanc-stl-dependencies/` (for example VTK), which appear only as files.

Consequence: a vulnerability scan based on this SBOM covers the operating-system layer, but not the medical imaging application itself.
This is a known, general weakness of image-based SBOMs. It is addressed with a supplementary SBOM of the embedded components: see [`embedded-components.md`](embedded-components.md).
