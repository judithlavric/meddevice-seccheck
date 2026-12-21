#!/usr/bin/env bash
# Generate a CycloneDX SBOM for the pinned Orthanc Docker image.
#
# The image is pulled directly from the registry, so Docker does not need to be
# installed. Pinning by digest makes the result reproducible: the same digest
# always resolves to exactly the same image content.
#
# Requirements: syft (tested with 1.58.0)
#   macOS:  brew install syft
#
# Usage: ./scripts/generate_sbom.sh

set -euo pipefail

IMAGE_REPO="docker.io/orthancteam/orthanc"
IMAGE_TAG="26.12.0"
IMAGE_DIGEST="sha256:50c85939a9b4f5755d09f298e54cba420ec208cd21a5d95e1cb8adc76f181d86"
PLATFORM="linux/amd64"   # fixed so results do not depend on the host CPU (e.g. Apple Silicon)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/sbom"
OUT_FILE="${OUT_DIR}/orthanc-${IMAGE_TAG}.cdx.json"

mkdir -p "${OUT_DIR}"

echo "syft version: $(syft version | awk '/^Version:/ {print $2}')"
echo "Scanning ${IMAGE_REPO}:${IMAGE_TAG}@${IMAGE_DIGEST} (${PLATFORM}) ..."

syft scan "registry:${IMAGE_REPO}:${IMAGE_TAG}@${IMAGE_DIGEST}" \
  --platform "${PLATFORM}" \
  --output "cyclonedx-json=${OUT_FILE}"

echo "SBOM written to ${OUT_FILE}"
