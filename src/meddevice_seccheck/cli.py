"""Command line entry point.

Example:
    python -m meddevice_seccheck scans/orthanc-26.12.0.grype.json \
        --context config/component_context.toml --out results/
"""

from __future__ import annotations

import argparse
from pathlib import Path

from .loader import ContextMap, load_grype_findings, load_kev_ids
from .report import write_csv, write_markdown
from .scoring import rank, score_finding


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prioritise Grype findings by patient risk instead of CVSS alone."
    )
    parser.add_argument("grype_json", type=Path, help="Grype output in JSON format")
    parser.add_argument("--context", type=Path, required=True, help="component context TOML file")
    parser.add_argument("--kev", type=Path, help="optional CISA KEV catalog JSON")
    parser.add_argument("--out", type=Path, default=Path("results"), help="output directory")
    parser.add_argument("--name", default=None, help="base name for output files")
    args = parser.parse_args(argv)

    kev_ids = load_kev_ids(args.kev) if args.kev else None
    findings = load_grype_findings(args.grype_json, kev_ids)
    contexts = ContextMap(args.context)
    scored = rank([score_finding(f, contexts.get(f.source_package)) for f in findings])

    args.out.mkdir(parents=True, exist_ok=True)
    name = args.name or args.grype_json.name.removesuffix(".json").removesuffix(".grype")
    csv_path = args.out / f"{name}.prioritized.csv"
    md_path = args.out / f"{name}.prioritized.md"
    write_csv(scored, csv_path)
    write_markdown(scored, md_path, title=f"Patient-risk prioritisation: {name}")

    print(f"{len(findings)} findings scored -> {csv_path}, {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
