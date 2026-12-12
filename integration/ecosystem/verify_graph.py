"""Verify the standalone consumer resolves exactly one Async Lattice package."""

import json
import sys
import tomllib
from pathlib import Path

metadata = json.load(sys.stdin)
manifest = Path(__file__).with_name("Cargo.toml")
with manifest.open("rb") as source:
    revision = tomllib.load(source)["dependencies"]["async-lattice"]["rev"]

packages = [
    package for package in metadata["packages"] if package["name"] == "async-lattice"
]
if len(packages) != 1:
    raise SystemExit(f"Expected one async-lattice package, found: {packages!r}")
source = packages[0]["source"] or ""
if not source.endswith(f"#{revision}"):
    raise SystemExit(f"Unexpected async-lattice source: {source}")
print(f"One shared async-lattice package: {source}")
