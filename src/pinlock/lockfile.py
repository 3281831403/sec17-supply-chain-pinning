"""Lockfile pinning: dependency closure, exact versions, integrity and registry trust.

Pipeline stages (see ``STAGES``):

``parse``  -> envelope/record shape and vocabulary checks
``resolve``-> duplicate/root checks plus the full reachable closure from ``app``
             (missing deps, unreachable records and cycles are rejected)
``pin``    -> exact three-segment versions, canonical sha512 digests, exact
             registry allow-list match and per-scope registry binding
``audit``  -> every resolved package must have a release pin with matching
             version and digest
``emit``   -> deterministic, name-sorted locked package list

Every rejection is a fresh verdict carrying an empty ``packages`` list: a
failed stage never leaks the intermediate package table.  All stage functions
copy their inputs, so repeated runs on the same payload are equal and the
caller's data is never mutated.
"""

from __future__ import annotations

import base64
import hashlib
import re

ERROR = "lockfile rejected"
STAGES = ("parse", "resolve", "pin", "audit", "emit")
MAX_PACKAGES = 8
LOCK_KEYS = ("version", "packages")
PACKAGE_KEYS = ("name", "version", "registry", "integrity", "dependencies")
POLICY_KEYS = ("registries", "scopes", "algorithms", "pinned")
BUNDLE_KEYS = ("lock", "policy")

# Strict exact forms.  Versions must be plain three-segment numeric releases
# (no ranges, tags, leading zeros on a segment, or partial versions).
# `\Z` (not `$`) anchors the very end of the string: `$` would also match just
# before a trailing newline, which would let e.g. "1.3.0\n" masquerade as an
# exact triple.
VERSION = re.compile(r"^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\Z")
NAME = re.compile(r"^(@[a-z0-9-]+/)?[a-z0-9][a-z0-9._-]{0,63}\Z")
REGISTRY = re.compile(r"^https://[a-z0-9][a-z0-9.-]+\Z")
# sha512- followed by exactly 86 standard-base64 characters and the mandatory
# two '=' padding (64 digest bytes -> 88 encoded characters total).
INTEGRITY = re.compile(r"^sha512-[A-Za-z0-9+/]{86}==\Z")
SHA512_PREFIX = "sha512-"
SHA512_DIGEST_BYTES = 64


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
    """Build a rollback verdict for ``stage`` with no package payload."""
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "packages": [],
        "audit": [],
    }


def _canonical_sha512_integrity(value):
    """Return True only for the strict canonical sha512 integrity form.

    Beyond the shape regex, the base64 payload must decode with strict
    alphabet/padding rules to exactly 64 bytes and re-encode to the same
    canonical string, so malformed or non-canonical base64 cannot pass.
    """
    if not isinstance(value, str) or INTEGRITY.match(value) is None:
        return False
    payload = value[len(SHA512_PREFIX):]
    try:
        raw = base64.b64decode(payload, validate=True)
    except (ValueError, TypeError):
        return False
    if len(raw) != SHA512_DIGEST_BYTES:
        return False
    return base64.b64encode(raw).decode("ascii") == payload


def parse(lock):
    """Validate the lockfile envelope and its package records.

    Only structural/vocabulary checks happen here; semantic policy checks
    (versions, digests, registries, closure) belong to the later stages so
    that each failure is attributed to its own stage.
    """
    if not isinstance(lock, dict) or set(lock) != set(LOCK_KEYS):
        _fail()
    version = lock["version"]
    packages = lock["packages"]
    # bool is a subclass of int but never a valid lockfile version.
    if not isinstance(version, int) or isinstance(version, bool):
        _fail()
    if version != 2:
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
        # Copy every record and its dependency list: parsing must never alias
        # or mutate the caller's lock structure.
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
        "stage": STAGES[0],
        "stages": [STAGES[0]],
        "version": version,
        "packages": checked,
        "resolved": [],
        "audit": [],
    }


def resolve(state):
    """Compute the dependency closure reachable from the application root.

    The returned ``resolved`` list is the DFS postorder of the reachable
    graph (dependencies first, each package once).  Rejected verdicts carry
    an empty ``resolved``/``packages`` payload so a failed closure never
    exposes a partial package list.
    """
    if state.get("stage") != STAGES[0]:
        return state

    table = {}
    for entry in state["packages"]:
        name = entry["name"]
        if name in table:
            return dict(
                state,
                stage=STAGES[1],
                stages=list(STAGES[:2]),
                decision="rejected",
                reason="duplicate_package",
                resolved=[],
                packages=[],
            )
        table[name] = entry

    if "app" not in table:
        return dict(
            state,
            stage=STAGES[1],
            stages=list(STAGES[:2]),
            decision="rejected",
            reason="missing_root",
            resolved=[],
            packages=[],
        )

    def reject(reason):
        return dict(
            state,
            stage=STAGES[1],
            stages=list(STAGES[:2]),
            decision="rejected",
            reason=reason,
            resolved=[],
            packages=[],
        )

    colour = {}  # name -> "grey" (on the DFS stack) | "black" (fully done)
    order = []

    def walk(name):
        mark = colour.get(name)
        if mark == "grey":
            return "circular_dependency"
        if mark == "black":
            return None
        colour[name] = "grey"
        for dependency in table[name]["dependencies"]:
            if dependency not in table:
                return "missing_dependency"
            problem = walk(dependency)
            if problem is not None:
                return problem
        colour[name] = "black"
        order.append(name)
        return None

    problem = walk("app")
    if problem is not None:
        return reject(problem)
    # Every declared record must be reachable from the root; anything else is
    # an unreachable package that could carry unrelated/untrusted code.
    if len(order) != len(table):
        return reject("unreachable_package")

    return dict(
        state,
        stage=STAGES[1],
        stages=list(STAGES[:2]),
        decision="accepted",
        resolved=order,
    )


def pin(state, policy):
    """Pin every resolved package to an exact version, digest and registry."""
    if state.get("stage") != STAGES[1]:
        return state
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        _fail()
    registries = policy["registries"]
    algorithms = policy["algorithms"]
    scopes = policy["scopes"]
    if not isinstance(registries, list) or not registries:
        _fail()
    if not isinstance(algorithms, list) or not algorithms:
        _fail()
    if not isinstance(scopes, dict):
        _fail()

    table = {entry["name"]: entry for entry in state["packages"]}

    def reject(reason):
        # Rollback to the pin stage without carrying any package list.
        return dict(
            state,
            stage=STAGES[2],
            stages=list(STAGES[:3]),
            decision="rejected",
            reason=reason,
            packages=[],
        )

    for name in state["resolved"]:
        entry = table[name]

        # Versions must be exact three-segment numeric values; ranges,
        # tags, partials and floating aliases all map to floating_version.
        if VERSION.match(entry["version"]) is None:
            return reject("floating_version")

        integrity = entry["integrity"]
        algorithm = integrity.partition("-")[0]
        if (
            algorithm not in algorithms
            or not _canonical_sha512_integrity(integrity)
        ):
            return reject("bad_integrity")

        # Registry provenance is an exact allow-list equality, never a
        # substring/contains match (registry.npmjs.org.evil must not match).
        registry = entry["registry"]
        if registry not in registries:
            return reject("untrusted_registry")

        # Scoped packages are bound to the registry declared for their scope
        # (e.g. @acme -> the private Acme registry).  An undeclared scope has
        # no allowed registry and is therefore rejected.
        if name.startswith("@"):
            scope = name.split("/", 1)[0]
            allowed = scopes.get(scope)
            if not isinstance(allowed, list) or registry not in allowed:
                return reject("scope_registry_mismatch")

    return dict(
        state,
        stage=STAGES[2],
        stages=list(STAGES[:3]),
        decision="accepted",
        resolved=list(state["resolved"]),
    )


def audit(state, policy):
    """Compare every resolved package against the release pinning table."""
    if state.get("stage") != STAGES[2]:
        return state
    pinned = policy["pinned"]
    if not isinstance(pinned, dict):
        _fail()

    table = {entry["name"]: entry for entry in state["packages"]}

    def reject(reason):
        return dict(
            state,
            stage=STAGES[3],
            stages=list(STAGES[:4]),
            decision="rejected",
            reason=reason,
            packages=[],
        )

    for name in state["resolved"]:
        entry = table[name]
        expected = pinned.get(name)
        # Every resolved package must have a release pin carrying both the
        # exact version and the content digest; a missing entry is fatal
        # rather than skipped.
        if (
            not isinstance(expected, dict)
            or not expected.get("version")
            or not expected.get("integrity")
        ):
            return reject("unpinned_dependency")
        if expected["version"] != entry["version"]:
            return reject("pin_version_mismatch")
        if expected["integrity"] != entry["integrity"]:
            return reject("pin_integrity_mismatch")

    return dict(
        state,
        stage=STAGES[3],
        stages=list(STAGES[:4]),
        decision="accepted",
        names=sorted(state["resolved"]),
    )


def emit(gated):
    """Emit the locked package list sorted by package name."""
    if gated.get("stage") != STAGES[3]:
        return gated
    if gated["decision"] != "accepted":
        return _rejected(STAGES[3], gated["reason"])

    table = {entry["name"]: entry for entry in gated["packages"]}
    locked = []
    # Name-ascending output makes the artifact deterministic and lets
    # downstream consumers diff it without relying on lockfile ordering.
    for name in sorted(gated["resolved"]):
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
        "stage": STAGES[4],
        "stages": list(STAGES),
        "reason": "fully_pinned",
        "packages": locked,
        "audit": [{"packages": len(locked), "digest": digest}],
    }


def run_lock(bundle):
    """Drive parse, resolve, pin, audit and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected(STAGES[0], "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected(STAGES[0], "malformed_policy")

    try:
        state = parse(bundle["lock"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected(STAGES[0], "malformed_lock")

    try:
        state = resolve(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected(STAGES[1], "malformed_graph")
    if state.get("decision") != "accepted":
        return _rejected(STAGES[1], state["reason"])

    try:
        state = pin(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected(STAGES[2], "malformed_pin")
    if state.get("decision") != "accepted":
        # Clean rollback verdict: no intermediate package list is carried.
        return _rejected(STAGES[2], state["reason"])

    try:
        gated = audit(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected(STAGES[3], "malformed_audit")
    if gated.get("decision") != "accepted":
        return _rejected(STAGES[3], gated["reason"])

    return emit(gated)
