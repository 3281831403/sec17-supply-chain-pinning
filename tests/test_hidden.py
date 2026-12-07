"""Hidden acceptance tests for sec17-supply-chain-pinning.

Fixed vectors only: no randomness, no clock, no network, no file writes.
"""

from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path

_HERE = Path(__file__).resolve()
for _candidate in (
    _HERE.parents[2] / "sec17-supply-chain-pinning" / "src",
    _HERE.parents[1] / "src",
    _HERE.parent / "src",
):
    if (_candidate / "pinlock" / "__init__.py").is_file():
        sys.path.insert(0, str(_candidate))
        break

import pytest  # noqa: E402

from pinlock import STAGES, audit, emit, parse, pin, profile, resolve, run_lock  # noqa: E402

R1 = "https://registry.npmjs.org"
R2 = "https://npm.acme.example"


def integrity(tag, algorithm="sha512"):
    raw = hashlib.new(algorithm, tag.encode()).digest()
    return "%s-%s" % (algorithm, base64.b64encode(raw).decode())


I_APP = integrity("app")
I_PAD = integrity("left-pad")
I_UTIL = integrity("util")
I_ZOD = integrity("zod")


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
            "zod": {"version": "3.22.4", "integrity": I_ZOD},
        },
    }
    base.update(over)
    return base


def bundle(packages=None, version=2, **over):
    return {"lock": lock(packages, version), "policy": policy(**over)}


def test_hidden_lock_version_contract():
    good = run_lock(bundle())
    assert good["state"] == "accepted"
    for bad in (1, 3, True):
        out = run_lock(bundle(version=bad))
        assert out["state"] == "rejected" and out["stage"] == "parse"


def test_hidden_version_must_be_exact():
    for bad in ("^1.3.0", "~1.3.0", "1.x", "*", "latest", "1.3", ">=1.3.0"):
        packages = [
            package("app", "2.1.0", R1, I_APP, ["left-pad"]),
            package("left-pad", bad, R1, I_PAD),
        ]
        out = run_lock(bundle(packages))
        assert out["state"] == "rejected" and out["stage"] == "pin"
        assert out["reason"] == "floating_version"


def test_hidden_integrity_matrix():
    cases = (
        "sha1-" + base64.b64encode(hashlib.sha1(b"x").digest()).decode(),
        "sha384-" + base64.b64encode(hashlib.sha384(b"x").digest()).decode(),
        "sha512-short==",
        "sha512-" + base64.b64encode(hashlib.sha512(b"x").digest()).decode()[:-1] + "A=",
        "deadbeef",
    )
    for value in cases:
        packages = [
            package("app", "2.1.0", R1, I_APP, ["left-pad"]),
            package("left-pad", "1.3.0", R1, value),
        ]
        out = run_lock(
            bundle(
                packages,
                pinned={
                    "app": {"version": "2.1.0", "integrity": I_APP},
                    "left-pad": {"version": "1.3.0", "integrity": value},
                },
            )
        )
        assert out["state"] == "rejected" and out["stage"] == "pin"
        assert out["reason"] == "bad_integrity"


def test_hidden_registry_is_exact():
    packages = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "1.3.0", "https://registry.npmjs.org.evil", I_PAD),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "rejected" and out["stage"] == "pin"
    assert out["reason"] == "untrusted_registry"


def test_hidden_scope_binding():
    onscope = run_lock(bundle())
    assert onscope["state"] == "accepted"

    packages = [
        package("app", "2.1.0", R1, I_APP, ["@acme/util"]),
        package("@acme/util", "0.4.1", R1, I_UTIL),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "rejected" and out["reason"] == "scope_registry_mismatch"

    honest = [
        package("app", "2.1.0", R1, I_APP, ["zod"]),
        package("zod", "3.22.4", R1, I_ZOD),
    ]
    assert run_lock(bundle(honest))["state"] == "accepted"


def test_hidden_closure_rules():
    missing = [
        package("app", "2.1.0", R1, I_APP, ["gone"]),
    ]
    out = run_lock(bundle(missing))
    assert out["state"] == "rejected" and out["reason"] == "missing_dependency"

    orphan = [
        package("app", "2.1.0", R1, I_APP, []),
        package("zod", "3.22.4", R1, I_ZOD),
    ]
    out = run_lock(bundle(orphan))
    assert out["state"] == "rejected" and out["reason"] == "unreachable_package"

    cycle = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "1.3.0", R1, I_PAD, ["@acme/util"]),
        package("@acme/util", "0.4.1", R2, I_UTIL, ["left-pad"]),
    ]
    out = run_lock(bundle(cycle))
    assert out["state"] == "rejected" and out["reason"] == "circular_dependency"

    rootless = [package("left-pad", "1.3.0", R1, I_PAD)]
    assert run_lock(bundle(rootless))["reason"] == "missing_root"

    twin = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "1.3.0", R1, I_PAD),
        package("left-pad", "1.3.0", R1, I_PAD),
    ]
    duplicated = run_lock(bundle(twin))
    assert duplicated["state"] == "rejected" and duplicated["stage"] == "resolve"
    assert duplicated["reason"] == "duplicate_package"


def test_hidden_release_pins_are_mandatory():
    unpinned = run_lock(bundle(pinned={"app": {"version": "2.1.0", "integrity": I_APP},
                                       "left-pad": {"version": "1.3.0", "integrity": I_PAD}}))
    assert unpinned["state"] == "rejected" and unpinned["stage"] == "audit"
    assert unpinned["reason"] == "unpinned_dependency"

    wrong_version = run_lock(bundle(pinned={
        "app": {"version": "2.1.0", "integrity": I_APP},
        "left-pad": {"version": "1.3.1", "integrity": I_PAD},
        "@acme/util": {"version": "0.4.1", "integrity": I_UTIL},
    }))
    assert wrong_version["reason"] == "pin_version_mismatch"

    wrong_digest = run_lock(bundle(pinned={
        "app": {"version": "2.1.0", "integrity": I_APP},
        "left-pad": {"version": "1.3.0", "integrity": I_ZOD},
        "@acme/util": {"version": "0.4.1", "integrity": I_UTIL},
    }))
    assert wrong_digest["reason"] == "pin_integrity_mismatch"


def test_hidden_pin_failure_rolls_back():
    packages = [
        package("app", "2.1.0", R1, I_APP, ["left-pad"]),
        package("left-pad", "^1.3.0", R1, I_PAD),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "rejected" and out["stage"] == "pin"
    assert out["stages"] == list(STAGES[:3])
    assert out["packages"] == [] and out["audit"] == []


def test_hidden_repeatable_and_pipeline():
    payload = bundle()
    first = run_lock(payload)
    second = run_lock(payload)
    assert first == second
    assert first["audit"][0]["digest"] == second["audit"][0]["digest"]
    assert [item["name"] for item in first["packages"]] == ["@acme/util", "app", "left-pad"]

    stated = parse(lock())
    stated = resolve(stated)
    assert stated["resolved"] == ["left-pad", "@acme/util", "app"]
    stated = pin(stated, policy())
    stated = audit(stated, policy())
    final = emit(stated)
    assert final["state"] == "accepted" and final["stages"] == list(STAGES)


def test_hidden_end_to_end_composite():
    packages = [
        package("app", "2.1.0", R1, I_APP, ["left-pad", "zod"]),
        package("left-pad", "1.3.0", R1, I_PAD),
        package("zod", "3.22.4", R1, I_ZOD, ["left-pad"]),
    ]
    out = run_lock(bundle(packages))
    assert out["state"] == "accepted"
    assert [item["name"] for item in out["packages"]] == ["app", "left-pad", "zod"]
    assert out["audit"] == [{"packages": 3, "digest": out["audit"][0]["digest"]}]

    confusion = [
        package("app", "2.1.0", R1, I_APP, ["left-pad", "zod"]),
        package("left-pad", "1.3.0", R1, I_PAD),
        package("zod", "3.22.4", "https://registry.npmjs.org.evil", I_ZOD, ["left-pad"]),
    ]
    blocked = run_lock(bundle(confusion))
    assert blocked["state"] == "rejected" and blocked["stage"] == "pin"
    assert blocked["packages"] == []
    assert blocked["stages"] == list(STAGES[:3])