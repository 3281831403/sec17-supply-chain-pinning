"""Public acceptance tests for the lockfile pinning exercise (surface level)."""

from __future__ import annotations

import base64
import hashlib

from pinlock import STAGES, parse, pin, profile, resolve, run_lock

R1 = "https://registry.npmjs.org"
R2 = "https://npm.acme.example"


def integrity(tag, algorithm="sha512"):
    raw = hashlib.new(algorithm, tag.encode()).digest()
    return "%s-%s" % (algorithm, base64.b64encode(raw).decode())


I_APP = integrity("app")
I_PAD = integrity("left-pad")
I_UTIL = integrity("util")


def package(name, version, registry, value, dependencies=()):
    return {
        "name": name,
        "version": version,
        "registry": registry,
        "integrity": value,
        "dependencies": list(dependencies),
    }


def lock(packages=None, version=2):
    if packages is None:
        packages = [
            package("app", "2.1.0", R1, I_APP, ["left-pad", "@acme/util"]),
            package("left-pad", "1.3.0", R1, I_PAD),
            package("@acme/util", "0.4.1", R2, I_UTIL, ["left-pad"]),
        ]
    return {"version": version, "packages": packages}


def policy(**over):
    base = {
        "registries": [R1, R2],
        "scopes": {"@acme": [R2]},
        "algorithms": ["sha512"],
        "pinned": {
            "app": {"version": "2.1.0", "integrity": I_APP},
            "left-pad": {"version": "1.3.0", "integrity": I_PAD},
            "@acme/util": {"version": "0.4.1", "integrity": I_UTIL},
        },
    }
    base.update(over)
    return base


def bundle(packages=None, version=2, **over):
    return {"lock": lock(packages, version), "policy": policy(**over)}


def test_profile_and_fully_pinned():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["lock_version"] == 2
    assert front["root"] == "app"
    assert front["algorithms"] == ["sha512"]

    out = run_lock(bundle())
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert [item["name"] for item in out["packages"]] == ["@acme/util", "app", "left-pad"]
    assert out["audit"][0]["packages"] == 3


def test_floating_version_is_refused():
    packages = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "^1.3.0", R1, I_PAD),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "rejected" and out["stage"] == "pin"
    assert out["reason"] == "floating_version"


def test_weak_integrity_is_refused():
    weak = integrity("left-pad", "sha1")
    packages = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "1.3.0", R1, weak),
    ]
    out = run_lock(bundle(packages, pinned={"app": {"version": "2.1.0", "integrity": I_APP},
                                            "left-pad": {"version": "1.3.0", "integrity": weak}}))
    assert out["state"] == "rejected" and out["stage"] == "pin"
    assert out["reason"] == "bad_integrity"


def test_scoped_package_must_use_its_own_registry():
    packages = [
        package("app", "2.1.0", R1, I_APP, ["@acme/util"]),
        package("@acme/util", "0.4.1", R1, I_UTIL),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "rejected" and out["stage"] == "pin"
    assert out["reason"] == "scope_registry_mismatch"


def test_missing_dependency_is_refused():
    packages = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "1.3.0", R1, I_PAD, ["gone"]),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "rejected" and out["stage"] == "resolve"
    assert out["reason"] == "missing_dependency"