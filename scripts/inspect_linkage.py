#!/usr/bin/env python3
"""Show which shared libraries the Orthanc binaries in the image actually load.

Used for triage: a vulnerable package that no Orthanc binary links against is
not in the execution path of the server. The image is downloaded layer by layer
from Docker Hub (no Docker needed); only ELF files are extracted, into a
temporary directory. Requires `readelf` (binutils) and `strings`.

Usage: python3 scripts/inspect_linkage.py > results/linkage-orthanc-26.12.0.txt
"""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPO = "orthancteam/orthanc"
DIGEST = "sha256:50c85939a9b4f5755d09f298e54cba420ec208cd21a5d95e1cb8adc76f181d86"
ARCH = "amd64"
EXTRACT_PREFIXES = ("usr/local/bin/", "usr/share/orthanc/plugins-available/", "usr/lib/x86_64-linux-gnu/")
# Libraries flagged in the prioritization (P1/P2) whose use we want to check.
WATCH = ["libjpeg.so.62", "libjpeg.so.8", "libopenjp2.so", "libcivetweb", "libcurl.so", "libssl.so", "libopenslide"]


def _registry(path: str, token: str, accept: str):
    req = urllib.request.Request(
        f"https://registry-1.docker.io/v2/{REPO}/{path}",
        headers={"Authorization": f"Bearer {token}", "Accept": accept},
    )
    return urllib.request.urlopen(req)


def download(dest: Path) -> None:
    token = json.load(urllib.request.urlopen(
        f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{REPO}:pull"))["token"]
    index = json.load(_registry(f"manifests/{DIGEST}", token,
                                "application/vnd.oci.image.index.v1+json,"
                                "application/vnd.docker.distribution.manifest.list.v2+json"))
    entry = next(m for m in index["manifests"] if m.get("platform", {}).get("architecture") == ARCH)
    manifest = json.load(_registry(f"manifests/{entry['digest']}", token,
                                   "application/vnd.oci.image.manifest.v1+json,"
                                   "application/vnd.docker.distribution.manifest.v2+json"))
    for layer in manifest["layers"]:
        blob = _registry(f"blobs/{layer['digest']}", token, "*/*").read()
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            members = [m for m in tar.getmembers()
                       if m.name.startswith(EXTRACT_PREFIXES) and (m.isfile() or m.issym())]
            for member in members:
                try:
                    tar.extract(member, dest, filter="data")
                except tarfile.FilterError:
                    pass  # e.g. symlinks to absolute paths; not needed for this check


def needed(path: Path) -> list[str]:
    out = subprocess.run(["readelf", "-d", str(path)], capture_output=True, text=True).stdout
    return [line.split("[")[1].rstrip("]") for line in out.splitlines() if "(NEEDED)" in line]


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        download(root)
        orthanc_bins = sorted(root.glob("usr/local/bin/*")) + sorted(root.glob("usr/share/orthanc/plugins-available/*.so"))
        system_libs = [p for p in root.glob("usr/lib/x86_64-linux-gnu/*.so*") if p.is_file() and not p.is_symlink()]

        print(f"Image: {REPO}@{DIGEST} ({ARCH})\n")
        print("== Orthanc binaries and plugins: watched libraries they link against")
        for b in orthanc_bins:
            hits = [n for n in needed(b) if any(w in n for w in WATCH)]
            print(f"{b.relative_to(root)}: {', '.join(hits) or '-'}")

        print("\n== System libraries that link against a watched library")
        for w in WATCH:
            users = sorted(str(p.relative_to(root)) for p in system_libs if any(w in n for n in needed(p)))
            print(f"{w}: {', '.join(users) or '-'}")

        orthanc = root / "usr/local/bin/Orthanc"
        strings = subprocess.run(["strings", str(orthanc)], capture_output=True, text=True).stdout
        print("\n== Embedded CivetWeb in the Orthanc binary")
        print("source path:", next((s for s in strings.splitlines() if "civetweb.c" in s), "-"))
        print("HTTP/2 option 'enable_http2' present:", "enable_http2" in strings)
        print("HPACK decoder present ('hpack'):", "hpack" in strings.lower())

        gdcm = root / "usr/share/orthanc/plugins-available/libOrthancGdcm.so"
        gstr = subprocess.run(["strings", str(gdcm)], capture_output=True, text=True).stdout
        print("\n== GDCM plugin")
        print("links libopenjp2:", any("openjp2" in n for n in needed(gdcm)))
        print("contains bundled OpenJPEG code:", "OpenJpeg" in gstr or "openjpeg.h" in gstr)


if __name__ == "__main__":
    main()
