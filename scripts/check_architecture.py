#!/usr/bin/env python3
"""Check declared dependency and feature boundaries without resolving packages."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FACADE = "dns-lattice"
CORE = FACADE + "-core"
MODEL = FACADE + "-model"
COORD = FACADE + "-async"
FOUNDATION = CORE
ASYNC = "async-lattice"
MATERIA = "mem-materia"
TRANSPORT = "transport-lattice"
TLS = "tls-lattice"
HTTP = "http-lattice"
QUIC = "quic-lattice"
PLATFORMS = ("linux", "windows", "macos")
REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
FOUNDATIONS = {ASYNC: "0.5.0", MATERIA: "0.5.0", "cap-potentia": "0.1.0"}
REQUIRED_FOUNDATIONS = {ASYNC, "async-lattice-core", MATERIA,
                        "mem-materia-core", "cap-potentia-core"}


def foundation_version(name):
    for family, version in FOUNDATIONS.items():
        if name == family or name.startswith(family + "-"):
            return version
    return None


def resolved_violations(metadata):
    errors = []
    by_name = {}
    git_sources = {family: set() for family in (TRANSPORT, TLS, HTTP, QUIC)}
    for package in metadata["packages"]:
        name = package["name"]
        expected = foundation_version(name)
        if expected is not None:
            by_name.setdefault(name, []).append(package)
            if package["version"] != expected or package["source"] != REGISTRY_SOURCE:
                errors.append(f"{name}: expected registry {expected}, got {package['id']}")
        for family in git_sources:
            if name == family or name.startswith(family + "-"):
                git_sources[family].add(package["source"])
                by_name.setdefault(name, []).append(package)
    for name in sorted(REQUIRED_FOUNDATIONS - by_name.keys()):
        errors.append(f"{name}: missing resolved foundation")
    for name, packages in sorted(by_name.items()):
        if len(packages) != 1:
            errors.append(f"{name}: multiple resolved identities")
    for family, sources in git_sources.items():
        if len(sources) != 1 or any(
            not source or not source.startswith(f"git+https://github.com/F000NKKK/{family}?rev=")
            for source in sources
        ):
            errors.append(f"{family}: expected one pinned canonical Git revision")
    return errors


def resolved_fixture():
    packages = [
        {"name": name, "version": foundation_version(name), "source": REGISTRY_SOURCE,
         "id": name + "@" + foundation_version(name)}
        for name in sorted(REQUIRED_FOUNDATIONS)
    ]
    for family in (TRANSPORT, TLS, HTTP, QUIC):
        packages.append({"name": family, "version": "0.1.0",
                         "source": f"git+https://github.com/F000NKKK/{family}?rev=abc#abc",
                         "id": family + "@0.1.0"})
    return {"packages": packages}


def edge(name, cfg=None, optional=False, kind="normal"):
    return name, cfg, optional, kind


# Existing compatibility debt, not a recommended runtime or new SDK surface.
LEGACY = set("tokio rustls rustls-pki-types tokio-rustls webpki-roots hyper hyper-util hyper-rustls http http-body-util tower-service bytes base64 h3 h3-quinn quinn".split())
TOKIO_FEATURES = {"net", "time", "rt", "macros", "io-util", "sync"}
POLICY = {
    CORE: set(),
    MODEL: {edge(CORE), edge("sha2", optional=True), edge("ring", optional=True)},
    COORD: {edge(ASYNC), edge(CORE), edge(MODEL), edge(ASYNC, kind="dev")},
    FACADE: {*(edge(name) for name in (ASYNC, MATERIA, COORD, CORE, MODEL, "async-trait", "futures-util")),
             *(edge(name, optional=True) for name in LEGACY | {TRANSPORT, TLS, HTTP, QUIC}),
             *(edge(name, kind="dev") for name in (ASYNC, "event-listener", "tokio", "rcgen", "ring"))},
}
FEATURES = {
    MODEL: {"dnssec-sha2": {"dep:sha2"}, "dnssec-ring": {"dep:ring"},
            "dnssec-validation": {"dnssec-sha2", "dnssec-ring"}},
    FACADE: {
        **{os: {f"{ASYNC}/{os}", f"{TRANSPORT}?/{os}", f"{TLS}?/{os}", f"{HTTP}?/{os}", f"{QUIC}?/{os}"}
           for os in PLATFORMS},
        **{name: {f"{MODEL}/{name}"} for name in
           ("dnssec-sha2", "dnssec-ring", "dnssec-validation")},
        "lattice-transport": {f"dep:{TRANSPORT}"},
        "native-transport": {"lattice-transport", f"{TRANSPORT}/native", f"{ASYNC}/native"},
        "lattice-tls": {"lattice-transport", f"dep:{TLS}"},
        "lattice-tls-ring": {"lattice-tls", f"{TLS}/rustls-ring"},
        "lattice-tls-aws-lc": {"lattice-tls", f"{TLS}/rustls-aws-lc"},
        "lattice-http": {"lattice-tls", f"dep:{HTTP}", f"{HTTP}/tls"},
        "lattice-doq": {f"dep:{QUIC}"},
        "lattice-http2": {"lattice-http", f"{HTTP}/http2-server"},
        "lattice-http3": {f"dep:{HTTP}", f"{HTTP}/http3", f"dep:{QUIC}"},
        # Legacy profiles remain isolated and may be removed by coordinated migration.
        "tokio-runtime": {"dep:tokio"},
        "tls-aws-lc": {"rustls?/aws-lc-rs", "hyper-rustls?/aws-lc-rs", "quinn?/rustls-aws-lc-rs"},
        "tls-ring": {"rustls?/ring", "hyper-rustls?/ring", "quinn?/rustls-ring"},
        "dot": {"tokio-runtime", *(f"dep:{name}" for name in
                 ("rustls", "rustls-pki-types", "tokio-rustls", "webpki-roots"))},
        "doh": {"tokio-runtime", *(f"dep:{name}" for name in LEGACY - {"tokio", "webpki-roots"})},
        "doq": {"tokio-runtime", *(f"dep:{name}" for name in
                 ("quinn", "rustls", "rustls-pki-types", "webpki-roots"))},
    },
}
DEP_FEATURES = {
    (COORD, edge(ASYNC, kind="dev")): {"native"},
    (FACADE, edge(ASYNC, kind="dev")): {"native"},
    (FACADE, edge("futures-util")): {"std"},
    (FACADE, edge(MATERIA)): {"native"},
    (FACADE, edge("tokio", optional=True)): TOKIO_FEATURES,
    (FACADE, edge("tokio", kind="dev")): TOKIO_FEATURES | {"rt-multi-thread", "test-util"},
    (FACADE, edge("rustls", optional=True)): {"tls12", "std"},
    (FACADE, edge("tokio-rustls", optional=True)): {"tls12"},
    (FACADE, edge("hyper", optional=True)): {"server"},
    (FACADE, edge("hyper-util", optional=True)): {"client-legacy", "http1", "http2", "tokio", "server", "server-auto"},
    (FACADE, edge("hyper-rustls", optional=True)): {"http1", "http2", "tls12", "webpki-roots"},
    (FACADE, edge("quinn", optional=True)): {"runtime-tokio"},
}
NO_DEFAULTS = {
    (FACADE, edge("futures-util")), (FACADE, edge(MATERIA)),
    (FACADE, edge("tokio", kind="dev")),
    *((FACADE, edge(name, optional=True)) for name in
      (TRANSPORT, TLS, HTTP, QUIC, "tokio", "rustls", "tokio-rustls", "hyper-util", "hyper-rustls", "quinn")),
}


def violations(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    by_name = {p["name"]: p for p in packages}
    errors = []
    if len(by_name) != len(packages) or len(packages) != len(members):
        errors.append("workspace package identities are missing or ambiguous")
    for name in sorted(POLICY.keys() - by_name.keys()):
        errors.append(f"{name}: expected workspace member missing")
    for name in sorted(by_name.keys() - POLICY.keys()):
        errors.append(f"{name}: new workspace member needs boundary review")
    for name, package in sorted(by_name.items()):
        if name not in POLICY:
            continue
        seen = set()
        for dep in package["dependencies"]:
            other = dep["name"]
            key = edge(other, dep["target"], dep["optional"], dep["kind"] or "normal")
            if key not in POLICY[name]:
                errors.append(f"{name}: forbidden dependency {key!r} ({dep['kind']})")
                continue
            if key in seen:
                errors.append(f"{name}: duplicate dependency {key!r}")
            seen.add(key)
            if other in POLICY:
                if other not in by_name:
                    errors.append(f"{name}: missing workspace target {other}")
                else:
                    expected = Path(by_name[other]["manifest_path"]).parent
                    actual = dep.get("path")
                    if actual is None or Path(actual).resolve() != expected.resolve():
                        errors.append(f"{name}: {other} must refer to its workspace member")
            version = foundation_version(other)
            if version is not None and (
                dep.get("source") != REGISTRY_SOURCE
                or dep.get("req") != f"={version}"
                or dep.get("path") is not None
            ):
                errors.append(f"{name}: {other} must be published crates.io {version}")
            expected = DEP_FEATURES.get((name, key), set())
            if set(dep["features"]) != expected:
                errors.append(f"{name}: unexpected feature requests on {other}")
            if dep["uses_default_features"] != ((name, key) not in NO_DEFAULTS):
                errors.append(f"{name}: unexpected default feature policy on {other}")
        for key in sorted(POLICY[name] - seen, key=repr):
            errors.append(f"{name}: required dependency declaration missing: {key!r}")
        actual = {key: set(value) for key, value in package["features"].items()}
        if not actual.get("default"):
            actual.pop("default", None)
        expected = FEATURES.get(name, {})
        for feature in sorted(actual.keys() | expected.keys()):
            if actual.get(feature) != expected.get(feature):
                errors.append(f"{name}: feature {feature!r} differs from policy")
    return errors


def fixture():
    packages = [
        {
            "id": name, "name": name,
            "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
            "dependencies": [
                {"name": dep, "kind": None if kind == "normal" else kind, "optional": opt, "target": cfg,
                 "features": sorted(DEP_FEATURES.get((name, edge(dep, cfg, opt, kind)), set())),
                 "uses_default_features": (name, edge(dep, cfg, opt, kind)) not in NO_DEFAULTS,
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None,
                 "source": REGISTRY_SOURCE if foundation_version(dep) else None,
                 "req": f"={foundation_version(dep)}" if foundation_version(dep) else None}
                for dep, cfg, opt, kind in sorted(edges, key=repr)
            ],
            "features": {key: sorted(value)
                         for key, value in FEATURES.get(name, {}).items()},
        }
        for name, edges in POLICY.items()
    ]
    return {"workspace_members": list(POLICY), "packages": packages}


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def package(self, name):
        return next(p for p in self.data["packages"] if p["name"] == name)

    def dependency(self, name, other, kind=None, target=None):
        return next(d for d in self.package(name)["dependencies"]
                    if d["name"] == other and d["kind"] == kind and d["target"] == target)

    def test_allowed(self):
        self.assertEqual(violations(self.data), [])

    def test_unknown_member(self):
        self.data["packages"].append({"id": "extra", "name": "extra"})
        self.data["workspace_members"].append("extra")
        self.assertTrue(any("boundary review" in e for e in violations(self.data)))

    def test_unreviewed_runtime(self):
        self.package(FOUNDATION)["dependencies"].append({
            "name": "tokio", "kind": None, "optional": True, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_new_build_dependency(self):
        self.package(FOUNDATION)["dependencies"].append({
            "name": "libc", "kind": "build", "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_new_feature(self):
        self.package(FACADE)["features"]["unreviewed"] = ["linux"]
        self.assertTrue(any("feature 'unreviewed'" in e for e in violations(self.data)))

    def test_default_stays_empty(self):
        self.package(FACADE)["features"]["default"] = ["tokio-runtime"]
        self.assertTrue(any("feature 'default'" in e for e in violations(self.data)))

    def test_native_profile_no_legacy(self):
        self.package(FACADE)["features"]["native-transport"].append("tokio-runtime")
        self.assertTrue(any("feature 'native-transport'" in e for e in violations(self.data)))

    def test_native_http_no_legacy(self):
        self.package(FACADE)["features"]["lattice-http"].append("doh")
        self.assertTrue(any("feature 'lattice-http'" in e for e in violations(self.data)))

    def test_http3_profile_no_legacy(self):
        self.package(FACADE)["features"]["lattice-http3"].append("doh")
        self.assertTrue(any("feature 'lattice-http3'" in e for e in violations(self.data)))

    def test_materia_boundary(self):
        self.dependency(FACADE, MATERIA)["features"] = ["runtime-dispatch"]
        self.assertTrue(any("feature requests" in e for e in violations(self.data)))

    def test_model_dnssec_optional(self):
        self.dependency(MODEL, "ring")["optional"] = False
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_legacy_optional(self):
        self.dependency(FACADE, "tokio")["optional"] = False
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_platform_weak_forwarding(self):
        self.package(FACADE)["features"]["linux"] = [f"{TLS}/linux"]
        self.assertTrue(any("feature 'linux'" in e for e in violations(self.data)))

    def test_internal_identity(self):
        self.dependency(COORD, MODEL)["path"] = None
        self.assertTrue(any("workspace member" in e for e in violations(self.data)))

    def test_dev_native_request(self):
        self.dependency(COORD, ASYNC, kind="dev")["features"] = []
        self.assertTrue(any("feature requests" in e for e in violations(self.data)))

    def test_wrong_tls_provider(self):
        self.package(FACADE)["features"]["lattice-tls-ring"] = ["lattice-tls", f"{TLS}/rustls-aws-lc"]
        self.assertTrue(any("feature 'lattice-tls-ring'" in e for e in violations(self.data)))

    def test_exact_published_foundation(self):
        for name in (ASYNC, MATERIA):
            dep = self.dependency(FACADE, name)
            dep["req"] = "=0.3.0"
            self.assertTrue(any("published crates.io" in e for e in violations(self.data)))
            dep["req"] = "=0.5.0"
            dep["source"] = None
            self.assertTrue(any("published crates.io" in e for e in violations(self.data)))
            dep["source"] = REGISTRY_SOURCE

    def test_resolved_foundations(self):
        self.assertEqual(resolved_violations(resolved_fixture()), [])
        for name in REQUIRED_FOUNDATIONS:
            data = resolved_fixture()
            package = next(p for p in data["packages"] if p["name"] == name)
            package["source"] = None
            self.assertTrue(any("expected registry" in e for e in resolved_violations(data)))

    def test_resolved_duplicate_and_missing_foundation(self):
        data = resolved_fixture()
        data["packages"].append(dict(data["packages"][0], version="0.3.0"))
        self.assertTrue(any("multiple resolved identities" in e for e in resolved_violations(data)))
        data["packages"] = [p for p in data["packages"] if p["name"] != MATERIA]
        self.assertTrue(any("missing resolved foundation" in e for e in resolved_violations(data)))

    def test_resolved_protocol_revision_split(self):
        data = resolved_fixture()
        data["packages"].append({"name": TLS + "-model", "version": "0.1.0",
                                 "source": f"git+https://github.com/F000NKKK/{TLS}?rev=def#def",
                                 "id": TLS + "-model@0.1.0"})
        self.assertTrue(any("one pinned canonical Git revision" in e for e in resolved_violations(data)))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--resolved", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    flags = ["--all-features"] if args.resolved else ["--no-deps"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", *flags, "--format-version", "1"],
        cwd=ROOT, text=True,
    ))
    errors = resolved_violations(metadata) if args.resolved else violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if args.resolved:
        print("Resolved foundation and protocol identities verified.")
    else:
        print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
