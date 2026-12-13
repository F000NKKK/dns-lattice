"""Verify the consumer resolves one shared runtime and one copy of each adapter."""

import json
import sys
import tomllib
from pathlib import Path

metadata = json.load(sys.stdin)
manifest = Path(__file__).with_name("Cargo.toml")
with manifest.open("rb") as source:
    config = tomllib.load(source)

dependencies = config["dependencies"]
adapters = config["dev-dependencies"]


def verify_package(name, revision):
    packages = [
        package for package in metadata["packages"] if package["name"] == name
    ]
    if len(packages) != 1:
        raise SystemExit(f"Expected one {name} package, found: {packages!r}")
    source = packages[0]["source"] or ""
    if not source.startswith("git+") or not source.endswith(f"#{revision}"):
        raise SystemExit(f"Unexpected {name} source: {source}")
    print(f"One {name} package: {source}")


for shared in ("async-lattice", "async-lattice-core", "async-lattice-platform"):
    verify_package(shared, dependencies["async-lattice"]["rev"])
for facade in ("net-lattice", "tunnel-lattice"):
    adapter = f"{facade}-async"
    revision = dependencies[facade]["rev"]
    if adapters[adapter]["rev"] != revision:
        raise SystemExit(f"{adapter} pin differs from {facade}")
    verify_package(facade, revision)
    verify_package(adapter, revision)
