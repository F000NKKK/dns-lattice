"""Verify the standalone consumer's shared runtime and adapter identities."""

import argparse
import copy
import json
import re
import sys
import tomllib
import unittest
from pathlib import Path

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
ASYNC = {
    "async-lattice", "async-lattice-core", "async-lattice-platform",
    "async-lattice-backend-native", "async-lattice-backend-linux",
    "async-lattice-backend-darwin", "async-lattice-backend-windows",
}
MATERIA = {
    "mem-materia-core", "mem-materia-platform", "mem-materia-backend-native",
}
WIRE = {
    "link-lattice-ethernet": "link-lattice",
    "ip-lattice": "ip-lattice",
    "ip-lattice-ipv4": "ip-lattice",
    "ip-lattice-ipv6": "ip-lattice",
    "transport-lattice-udp": "transport-lattice",
}
EXTERNAL = {
    "tokio", "tokio-macros", "tokio-util", "tokio-stream", "tokio-rustls",
    "async-io", "async-std", "smol", "async-executor",
}


def verify(metadata, config):
    dependencies = config["dependencies"]
    adapters = config["dev-dependencies"]
    errors = []
    packages = {}
    for package in metadata["packages"]:
        packages.setdefault(package["name"], []).append(package)
    external = packages.keys() & EXTERNAL
    if external:
        errors.append(f"Unexpected external runtimes: {', '.join(sorted(external))}")

    def one(name):
        found = packages.get(name, [])
        if len(found) != 1:
            errors.append(f"Expected one {name} package, found {len(found)}")
            return None
        return found[0]

    def registry(name, version):
        package = one(name)
        if package and (package["version"] != version or package.get("source") != REGISTRY):
            errors.append(f"Unexpected {name} registry identity: {package!r}")

    def git(name, pin, repository):
        package = one(name)
        revision = pin.get("rev", "")
        if not re.fullmatch(r"[a-f0-9]{40}", revision):
            errors.append(f"Expected exact Git revision for {name}")
            return
        expected = f"https://github.com/F000NKKK/{repository}"
        if pin.get("git") != expected:
            errors.append(f"Unexpected {name} declared Git repository")
        if package:
            source = package.get("source") or ""
            # Cargo records the requested revision and the resolved commit.
            if not (source.startswith(f"git+{expected}?")
                    and source.endswith(f"#{revision}")):
                errors.append(f"Unexpected {name} source: {source}")

    def foundation(label, facade, pin, expected):
        version = pin.get("version", "")
        if (not re.fullmatch(r"=\d+\.\d+\.\d+", version)
                or any(key in pin for key in ("git", "rev", "path", "registry"))):
            errors.append(f"{label} must be pinned to an exact crates.io release")
            return
        for name in sorted(expected):
            registry(name, version[1:])
        for name in sorted(packages):
            if name.startswith(f"{facade}-") and name not in expected:
                errors.append(f"Unexpected {label} foundation crate: {name}")

    foundation("Async Lattice", "async-lattice", dependencies["async-lattice"], ASYNC)
    # Async and the packet fixture use the same published Materia family.
    foundation("Materia", "mem-materia", adapters["mem-materia"], MATERIA | {"mem-materia"})

    for facade in ("net-lattice", "tunnel-lattice"):
        adapter = f"{facade}-async"
        if adapters[adapter].get("rev") != dependencies[facade].get("rev"):
            errors.append(f"{adapter} pin differs from {facade}")
        git(facade, dependencies[facade], facade)
        git(adapter, adapters[adapter], facade)

    platform = "tunnel-lattice-platform"
    if adapters[platform].get("rev") != dependencies["tunnel-lattice"].get("rev"):
        errors.append(f"{platform} pin differs from tunnel-lattice")
    git(platform, adapters[platform], "tunnel-lattice")
    # Verify the wire codecs and their shared models, not only the facades.
    for name, repository in WIRE.items():
        git(name, adapters[name], repository)
        git(repository + "-model", adapters[name], repository)
    return errors


def fixture():
    revision = "a" * 40
    pins = {
        name: {"git": f"https://github.com/F000NKKK/{name}", "rev": revision}
        for name in ("net-lattice", "tunnel-lattice", *sorted(set(WIRE.values())))
    }
    config = {
        "dependencies": {"async-lattice": {"version": "=0.2.0"},
                         **{name: pins[name] for name in ("net-lattice", "tunnel-lattice")}},
        "dev-dependencies": {
            "mem-materia": {"version": "=0.2.0"},
            "net-lattice-async": dict(pins["net-lattice"]),
            "tunnel-lattice-async": dict(pins["tunnel-lattice"]),
            "tunnel-lattice-platform": dict(pins["tunnel-lattice"]),
            **{name: dict(pins[repository]) for name, repository in WIRE.items()},
        },
    }
    packages = [
        {"name": name, "version": "0.2.0", "source": REGISTRY}
        for name in sorted(ASYNC | MATERIA | {"mem-materia"})
    ]
    sources = {
        "net-lattice": "net-lattice",
        "tunnel-lattice": "tunnel-lattice",
        "net-lattice-async": "net-lattice",
        "tunnel-lattice-async": "tunnel-lattice",
        "tunnel-lattice-platform": "tunnel-lattice",
        **WIRE,
        **{repository + "-model": repository for repository in WIRE.values()},
    }
    for name, repository in sources.items():
        packages.append({
            "name": name, "version": "0.1.0",
            "source": f"git+{pins[repository]['git']}?rev={revision}#{revision}",
        })
    return {"packages": packages}, config


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.metadata, self.config = fixture()

    def package(self, name):
        return next(p for p in self.metadata["packages"] if p["name"] == name)

    def errors(self):
        return verify(self.metadata, self.config)

    def test_allowed(self):
        self.assertEqual(self.errors(), [])

    def test_old_git_runtime(self):
        self.config["dependencies"]["async-lattice"] = {"rev": "a" * 40}
        self.assertTrue(any("exact crates.io" in e for e in self.errors()))

    def test_duplicate_runtime(self):
        duplicate = copy.copy(self.package("async-lattice-core"))
        duplicate["version"] = "0.1.0"
        self.metadata["packages"].append(duplicate)
        self.assertTrue(any("found 2" in e for e in self.errors()))

    def test_wrong_registry(self):
        self.package("async-lattice-core")["source"] = "registry+https://example.invalid"
        self.assertTrue(any("registry identity" in e for e in self.errors()))

    def test_missing_native_provider(self):
        self.metadata["packages"].remove(self.package("async-lattice-backend-windows"))
        self.assertTrue(any("found 0" in e for e in self.errors()))

    def test_materia_version(self):
        self.package("mem-materia-core")["version"] = "0.1.0"
        self.assertTrue(any("registry identity" in e for e in self.errors()))

    def test_materia_release_follows_exact_consumer_pin(self):
        self.config["dev-dependencies"]["mem-materia"]["version"] = "=0.3.0"
        self.assertTrue(any("mem-materia-core registry identity" in e for e in self.errors()))
        for name in MATERIA | {"mem-materia"}:
            self.package(name)["version"] = "0.3.0"
        self.assertEqual(self.errors(), [])

    def test_materia_rejects_git_pin_even_at_matching_version(self):
        self.config["dev-dependencies"]["mem-materia"]["git"] = "https://github.com/F000NKKK/mem-materia"
        self.assertTrue(any("Materia must be pinned to an exact crates.io release" in e
                            for e in self.errors()))

    def test_adapter_pin(self):
        self.config["dev-dependencies"]["net-lattice-async"]["rev"] = "b" * 40
        self.assertTrue(any("pin differs" in e for e in self.errors()))

    def test_duplicate_wire_model(self):
        self.metadata["packages"].append(copy.copy(self.package("link-lattice-model")))
        self.assertTrue(any("found 2" in e for e in self.errors()))

    def test_duplicate_ip_facade(self):
        self.metadata["packages"].append(copy.copy(self.package("ip-lattice")))
        self.assertTrue(any("Expected one ip-lattice package, found 2" in e for e in self.errors()))

    def test_wire_pin_mismatch(self):
        self.config["dev-dependencies"]["ip-lattice-ipv6"]["rev"] = "b" * 40
        self.assertTrue(any("Unexpected ip-lattice-ipv6 source" in e for e in self.errors()))

    def test_external_runtime(self):
        self.metadata["packages"].append({"name": "tokio"})
        self.assertTrue(any("external runtimes" in e for e in self.errors()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(GraphTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    with Path(__file__).with_name("Cargo.toml").open("rb") as source:
        config = tomllib.load(source)
    errors = verify(json.load(sys.stdin), config)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Canonical Async, Materia, Net and Tunnel package identities verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
