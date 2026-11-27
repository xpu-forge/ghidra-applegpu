#!/usr/bin/env python3
# Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later
"""Write a CycloneDX SBOM for the ghidra-applegpu extension.

The module version is read from the repository, never hard-coded: from
--version if given, otherwise from `git describe --tags` (a leading "v" is
dropped). The workflows pass the tag on a release and let CI fall back to
git describe.

Usage:
    python3 scripts/generate_sbom.py --ghidra-version 12.1.3 --out dist/sbom.json
"""

import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path

NAME = "ghidra-applegpu"
LICENSE = "AGPL-3.0-or-later"


def repo_version(root: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "describe", "--tags", "--always"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"generate_sbom: cannot read version from git ({exc}); pass --version")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", help="module version; default: git describe --tags")
    ap.add_argument("--ghidra-version", required=True)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    root = Path(__file__).resolve().parents[1]
    version = args.version or repo_version(root)
    if version.startswith("v"):
        version = version[1:]

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "component": {
                "type": "application",
                "name": NAME,
                "version": version,
                "licenses": [{"license": {"id": LICENSE}}],
                "purl": f"pkg:github/xpu-forge/{NAME}@{version}",
            },
        },
        "components": [
            {
                # Shipped in the zip: the G15 grammar is generated from Mesa's
                # src/asahi/isa/AGX2.xml (MIT); NOTICE.md carries the notice.
                "type": "file",
                "name": "data/languages/applegpu_agx2.sinc",
                "description": "G15 grammar generated from Mesa's AGX2.xml (Asahi ISA description)",
                "licenses": [{"license": {"id": "MIT"}}],
                "copyright": "Copyright 2025 Valve Corporation",
                "externalReferences": [
                    {
                        "type": "vcs",
                        "url": "https://gitlab.freedesktop.org/mesa/mesa/-/blob/main/src/asahi/isa/AGX2.xml",
                    }
                ],
            },
            {
                "type": "application",
                "name": "Ghidra",
                "version": args.ghidra_version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:github/NationalSecurityAgency/ghidra@{args.ghidra_version}",
            },
        ],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(sbom, indent=2) + "\n")
    print(f"generate_sbom: wrote {args.out} for {NAME} {version}")


if __name__ == "__main__":
    main()
