#!/usr/bin/env bash
# Find third-party components compiled into Orthanc binaries.
#
# Statically linked libraries leave traces in the binary: build paths such as
# /build/openssl-3.5.9/ and version strings. These components are invisible to
# package-based SBOM tools (Syft reads package-manager metadata only).
#
# Usage: ./scripts/find_embedded_components.sh <extracted image root>
#   (extract the image e.g. with scripts/inspect_linkage.py or `docker export`)
# Requirements: strings (binutils)

set -eu  # no pipefail: grep -m1 closes the pipe early (SIGPIPE in strings)
ROOT="${1:?path to extracted image root}"
BIN="${ROOT}/usr/local/bin/Orthanc"
GDCM="${ROOT}/usr/share/orthanc/plugins-available/libOrthancGdcm.so"

echo "== Build paths of statically linked sources in ${BIN#${ROOT}}"
strings "$BIN" | grep -oE '/build/[A-Za-z0-9_.+-]+' | sort | uniq -c | sort -rn

echo "== OpenSSL version string"
strings "$BIN" | grep -m1 -E 'OpenSSL [0-9]+\.[0-9]+\.[0-9]+'

echo "== GDCM version"
strings "$GDCM" | grep -m1 -E '^3\.[0-9]+\.[0-9]+$'

echo "== OpenJPEG bundled in GDCM (version string next to OpenJPEG error messages)"
strings -n 3 "$GDCM" | grep -B1 -A1 -E '^2\.[0-9]+\.[0-9]+$' | grep -A2 -B2 'marker' | head -5
