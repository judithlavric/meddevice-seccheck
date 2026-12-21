#!/usr/bin/env bash
# Scan the Orthanc SBOM for known vulnerabilities with Grype.
#
# Grype matches every component in the SBOM against its vulnerability
# database (NVD, Ubuntu security notices, GitHub advisories, and others).
# Scanning the SBOM instead of the image means the result refers to exactly
# the component list that is committed in sbom/.
#
# Requirements: grype (tested with 0.124.0)
#   macOS:  brew install grype
#
# Usage: ./scripts/scan_vulnerabilities.sh

set -euo pipefail

IMAGE_TAG="26.12.0"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SBOM_FILE="${REPO_ROOT}/sbom/orthanc-${IMAGE_TAG}.cdx.json"
OUT_DIR="${REPO_ROOT}/scans"
OUT_BASE="${OUT_DIR}/orthanc-${IMAGE_TAG}.grype"

mkdir -p "${OUT_DIR}"

# Results depend on the database date, so update it and record its status.
grype db update
grype db status

grype "sbom:${SBOM_FILE}" --output "json=${OUT_BASE}.json" --output "table=${OUT_BASE}.txt"

# The JSON descriptor contains the local cache path, which includes the
# user's home directory. Remove it before the file is committed.
python3 - "${OUT_BASE}.json" <<'PY'
import json, sys
path = sys.argv[1]
with open(path) as f:
    data = json.load(f)
data["descriptor"]["configuration"]["db"]["cache-dir"] = "<local grype cache>"
data["descriptor"]["db"]["status"]["path"] = "<local grype cache>/6/vulnerability.db"
with open(path, "w") as f:
    json.dump(data, f, separators=(",", ":"))
PY

echo "Results written to ${OUT_BASE}.json and ${OUT_BASE}.txt"
