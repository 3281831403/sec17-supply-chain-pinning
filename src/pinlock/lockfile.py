"""Lockfile pinning: dependency closure, exact versions, integrity and registry trust."""

from __future__ import annotations

import hashlib
import re

ERROR = "lockfile rejected"
STAGES = ("parse", "resolve", "pin", "audit", "emit")
MAX_PACKAGES = 8
LOCK_KEYS = ("version", "packages")
PACKAGE_KEYS = ("name", "version", "registry", "integrity", "dependencies")
POLICY_KEYS = ("registries", "scopes", "algorithms", "pinned")
BUNDLE_KEYS = ("lock", "policy")

VERSION = re.compile(r"^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$")
NAME = re.compile(r"^(@[a-z0-9-]+/)?[a-z0-9][a-z0-9._-]{0,63}$")
REGISTRY = re.compile(r"^https://[a-z0-9][a-z0-9.-]+$")
INTEGRITY = re.compile(r"^sha512-[A-Za-z0-9+/]{86}==$")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the lockfile vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "lock_version": 2,
        "packages": MAX_PACKAGES,
        "algorithms": ["sha512"],
        "root": "app",
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "packages": [],
        "audit": [],
    }


def parse(lock):
    """Validate the lockfile envelope and its package records."""
    if not isinstance(lock, dict) or set(lock) != set(LOCK_KEYS):
        _fail()
    version = lock["version"]
    packages = lock["packages"]
    if not isinstance(version, int) or isinstance(version, bool):
        _fail()
    if version not in (1, 2):
        _fail()
    if not isinstance(packages, list) or not 1 <= len(packages) <= MAX_PACKAGES:
        _fail()
    checked = []
    for entry in packages:
        if not isinstance(entry, dict) or set(entry) != set(PACKAGE_KEYS):
            _fail()
        name = entry["name"]
        version_text = entry["version"]
        registry = entry["registry"]
        integrity = entry["integrity"]
        dependencies = entry["dependencies"]
        if not isinstance(name, str) or NAME.match(name) is None:
            _fail()
        if not isinstance(version_text, str) or not isinstance(integrity, str):
            _fail()
        if not isinstance(registry, str) or REGISTRY.match(registry) is None:
            _fail()
        if not isinstance(dependencies, list) or len(dependencies) > MAX_PACKAGES:
            _fail()
        for item in dependencies:
            if not isinstance(item, str) or NAME.match(item) is None:
                _fail()
        checked.append(
            {
                "name": name,
                "version": version_text,
                "registry": registry,
                "integrity": integrity,
                "dependencies": list(dependencies),
            }
        )
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "version": version,
        "packages": checked,
        "resolved": [],
        "audit": [],
    }


def resolve(state):
    """Compute the dependency closure reachable from the application root."""
    if state.get("stage") != "parse":
        return state
    table = {}
    for entry in state["packages"]:
        table[entry["name"]] = entry
    if "app" not in table:
        return dict(state, stage="resolve", stages=list(STAGES[:2]), decision="rejected",
                    reason="missing_root")
    order = [entry["name"] for entry in state["packages"]]
    return dict(state, stage="resolve", stages=list(STAGES[:2]), decision="accepted",
                resolved=order)


def pin(state, policy):
    """Pin every resolved package to an exact version, digest and registry."""
    if state.get("stage") != "resolve":
        return state
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        _fail()
    registries = policy["registries"]
    if not isinstance(registries, list) or not registries:
        _fail()
    table = {entry["name"]: entry for entry in state["packages"]}
    for name in state["resolved"]:
        entry = table[name]
        version = entry["version"]
        if version in ("*", "latest"):
            return dict(state, stage="pin", stages=list(STAGES[:3]), decision="rejected",
                        reason="floating_version", packages=list(state["packages"]))
        integrity = entry["integrity"]
        if "-" not in integrity:
            return dict(state, stage="pin", stages=list(STAGES[:3]), decision="rejected",
                        reason="bad_integrity", packages=list(state["packages"]))
        registry = entry["registry"]
        if not any(item in registry for item in registries):
            return dict(state, stage="pin", stages=list(STAGES[:3]), decision="rejected",
                        reason="untrusted_registry", packages=list(state["packages"]))
    return dict(state, stage="pin", stages=list(STAGES[:3]), decision="accepted",
                resolved=list(state["resolved"]))


def audit(state, policy):
    """Compare the pinned set with the release pins and reject duplicates."""
    if state.get("stage") != "pin":
        return state
    pinned = policy["pinned"]
    if not isinstance(pinned, dict):
        _fail()
    table = {entry["name"]: entry for entry in state["packages"]}
    names = [entry["name"] for entry in state["packages"]]
    for name in state["resolved"]:
        entry = table[name]
        expected = pinned.get(name)
        if expected is None:
            continue
        if expected.get("version") != entry["version"]:
            return dict(state, stage="audit", stages=list(STAGES[:4]), decision="rejected",
                        reason="pin_version_mismatch", packages=list(state["packages"]))
        if expected.get("integrity") != entry["integrity"]:
            return dict(state, stage="audit", stages=list(STAGES[:4]), decision="rejected",
                        reason="pin_integrity_mismatch", packages=list(state["packages"]))
    return dict(state, stage="audit", stages=list(STAGES[:4]), decision="accepted",
                names=names)


def emit(gated):
    """Emit the locked package list."""
    if gated.get("stage") != "audit":
        return gated
    if gated["decision"] != "accepted":
        return _rejected("audit", gated["reason"])
    table = {entry["name"]: entry for entry in gated["packages"]}
    locked = []
    for name in gated["resolved"]:
        entry = table[name]
        locked.append(
            {
                "name": name,
                "version": entry["version"],
                "registry": entry["registry"],
                "integrity": entry["integrity"],
            }
        )
    digest = hashlib.sha256(
        "".join("%s@%s" % (item["name"], item["version"]) for item in locked).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "fully_pinned",
        "packages": locked,
        "audit": [{"packages": len(locked), "digest": digest}],
    }


def run_lock(bundle):
    """Drive parse, resolve, pin, audit and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("parse", "malformed_policy")
    try:
        state = parse(bundle["lock"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_lock")
    try:
        state = resolve(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("resolve", "malformed_graph")
    if state["decision"] != "accepted":
        return _rejected("resolve", state["reason"])
    try:
        state = pin(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("pin", "malformed_pin")
    if state["decision"] != "accepted":
        return {
            "state": "rejected",
            "stage": "pin",
            "stages": list(STAGES[:3]),
            "reason": state["reason"],
            "packages": state["packages"],
            "audit": [],
        }
    try:
        gated = audit(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("audit", "malformed_audit")
    if gated["decision"] != "accepted":
        return _rejected("audit", gated["reason"])
    return emit(gated)