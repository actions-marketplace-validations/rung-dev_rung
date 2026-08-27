"""Packaging conformance: the in-session-provable slice of the PyPI packaging
work. Wheel build/install criteria are environment-gated and NOT exercised
here; these prove the resolution logic and the console-script contract with
src/ on sys.path. Stdlib only.

Run:  python3 gate/test_packaging.py
This file inserts REPO/src on sys.path itself, so it also runs under a plain
`python3 -m unittest` from the repo root.
"""
import contextlib
import importlib.resources
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parent.parent
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FLAGSHIP = REPO / "gate" / "cases" / "sync-connector-stdio-purity" / "bundle.json"
BUNDLED_POLICY = SRC / "rung" / "data" / "default_policy.json"
SOURCE_POLICY = REPO / "policy" / "default.json"
SCHEMA_NAME = "evidence-bundle-v2.schema.json"
BUNDLED_SCHEMA = SRC / "rung" / "data" / "schema" / SCHEMA_NAME
SOURCE_SCHEMA = REPO / "schema" / SCHEMA_NAME
# The schema is served at its own $id. That URL is published from the separate
# rung-dev.github.io repo, so no in-repo test can reach it; this offline invariant
# instead ties the $id, the filename, and the publish path together, so a version
# bump cannot ship a schema whose $id points somewhere it was never published.
PUBLISHED_SCHEMA_BASE = "https://rung-dev.github.io/schema/"
BUNDLED_SKILL = SRC / "rung" / "data" / "skill"
SOURCE_SKILL = REPO / "skill"
PYPROJECT = REPO / "pyproject.toml"

# Three values in this repo have exactly one source of truth and are hand-copied
# elsewhere: the package version (src/rung/__init__.py), the gate's self-hash, and
# the default policy's hash. Every copy is somewhere that can go stale in silence,
# and one already had: at the 0.6.0 tag the README's illustrative gate_sha256 still
# showed the 0.5.1 gate, because nothing compared the two. The tests at the bottom
# of this file are that comparison.
#
# (path relative to REPO, what it pins, regex capturing the version)
VERSION_PINS = (
    ("action.yml", "the action's default rung-ai version", r'default:\s*"(\d+\.\d+\.\d+)"'),
    ("README.md", "the container tag", r"ghcr\.io/rung-dev/rung:(\d+\.\d+\.\d+)"),
    ("README.md", "the action ref", r"rung-dev/rung@v(\d+\.\d+\.\d+)"),
    ("npm/README.md", "the container tag", r"ghcr\.io/rung-dev/rung:(\d+\.\d+\.\d+)"),
    ("npm/README.md", "the action ref", r"rung-dev/rung@v(\d+\.\d+\.\d+)"),
    ("npm/bin/cli.js", "the container tag", r"ghcr\.io/rung-dev/rung:(\d+\.\d+\.\d+)"),
    ("npm/package.json", "the npm package version", r'"version":\s*"(\d+\.\d+\.\d+)"'),
)
# Files that must carry NO version literal, because each derives the version at
# build or release time: pyproject.toml reads __version__ via hatchling, and the
# workflows tag from the git tag or publish whatever the wheel declares. A literal
# here would mistag an image or mispublish a release with nothing to catch it.
VERSION_FREE = (PYPROJECT, REPO / "Dockerfile") + tuple(
    sorted((REPO / ".github" / "workflows").glob("*.yml")))


@contextlib.contextmanager
def _muffle():
    """Swallow a main()'s stdout/stderr so the test log stays clean."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        yield


def _schema_required_violations(doc):
    """Required-field violations of `doc` against the reference schema.

    A deliberate SUBSET of JSON Schema: it walks `required` arrays through
    `properties`, `items`, and `$ref` into `$defs`, and checks nothing else (no
    types, no enums, no `oneOf` branch selection, no formats). The runtime is
    stdlib-only and ships no validator, and this is test-only scaffolding, so it
    stays small enough to audit by eye rather than becoming a second
    implementation of the schema.

    Returns a list of `path: missing required 'key'` strings, empty when clean.
    """
    schema = json.loads(SOURCE_SCHEMA.read_text())
    defs = schema.get("$defs", {})

    def deref(spec):
        # One hop is enough: the schema never chains $ref through another $ref.
        ref = spec.get("$ref")
        return defs[ref.split("/")[-1]] if ref else spec

    def walk(node, spec, path, out):
        if not isinstance(node, dict):
            return
        for key in spec.get("required", []):
            if key not in node:
                out.append(f"{path}: missing required {key!r}")
        props = spec.get("properties", {})
        for key, val in node.items():
            sub = props.get(key)
            if sub is None:
                continue  # an undeclared key is the root-key test's business
            sub = deref(sub)
            if sub.get("type") == "array" and isinstance(val, list):
                item = deref(sub.get("items", {}))
                for i, elem in enumerate(val):
                    walk(elem, item, f"{path}.{key}[{i}]", out)
            elif isinstance(val, dict):
                walk(val, sub, f"{path}.{key}", out)

    out = []
    walk(doc, schema, "<root>", out)
    return out


class ResolverHappyPath(unittest.TestCase):
    """US2 AC5: with src/ on the path, the resolver yields the bundled default's
    real bytes and gating with no explicit policy succeeds."""

    def test_default_policy_path_yields_bundled_bytes(self):
        import rung.gate as gate
        with gate.default_policy_path() as p:
            got = pathlib.Path(p).read_bytes()
        self.assertEqual(got, BUNDLED_POLICY.read_bytes())

    def test_gate_default_policy_passes_flagship(self):
        import rung.gate as gate
        with _muffle():
            rc = gate.main([str(FLAGSHIP)])
        self.assertEqual(rc, gate.EXIT_PASS)


class ResolverFailClosed(unittest.TestCase):
    """US2 AC4 (NOT env-gated): a missing/unreadable bundled default policy fails
    closed to exit 2 with no traceback, in BOTH entrypoints. as_file() raises at
    context entry on the zipimport/missing-resource case; the resolver must
    translate that to gate.GateInputError so main()'s existing catch handles it."""

    def test_resolver_translates_missing_resource_to_gateinputerror(self):
        import rung.gate as gate
        with mock.patch("importlib.resources.files", side_effect=FileNotFoundError("boom")):
            with self.assertRaises(gate.GateInputError):
                with gate.default_policy_path():
                    pass

    def test_gate_missing_default_policy_exits_2(self):
        import rung.gate as gate
        with mock.patch("importlib.resources.files", side_effect=FileNotFoundError("boom")):
            with _muffle():
                rc = gate.main([str(FLAGSHIP)])
        self.assertEqual(rc, gate.EXIT_USAGE)

    def test_run_missing_default_policy_exits_2(self):
        import rung.run as run
        import rung.gate as gate
        with mock.patch("importlib.resources.files", side_effect=FileNotFoundError("boom")):
            with _muffle():
                rc = run.main(["--rung", "1", "--surface", "cli", "--tier", "medium",
                               "--", sys.executable, "-c", "print('hi')"])
        self.assertEqual(rc, gate.EXIT_USAGE)


class ConsoleScriptContract(unittest.TestCase):
    """US3 AC4: the console-script wrapper invokes main() with NO args, so main
    must read sys.argv[1:] itself and return an int, never raise TypeError. This
    is not covered by `python -m rung.cli` (that path passes sys.argv[1:]
    explicitly via the __main__ block)."""

    def _zero_arg_main(self, mod, argv):
        saved = sys.argv
        sys.argv = argv
        try:
            with _muffle():
                rc = mod.main()  # no args -> must read sys.argv[1:]
        finally:
            sys.argv = saved
        self.assertIsInstance(rc, int)
        return rc

    def test_cli_zero_arg_main(self):
        import rung.cli as cli
        self.assertEqual(self._zero_arg_main(cli, ["rung", "gate", str(FLAGSHIP)]), 0)

    def test_gate_zero_arg_main(self):
        import rung.gate as gate
        self.assertEqual(self._zero_arg_main(gate, ["gate", str(FLAGSHIP)]), 0)

    def test_run_zero_arg_main(self):
        import rung.run as run
        # Valid flags but no probe -> run's own no-probe usage error (int 2). This
        # exercises the zero-arg main path while getting past argparse's required
        # --rung/--surface (a bare ["run"] would SystemExit in _parse before the
        # int return, testing argparse rather than main's argv defaulting).
        self.assertEqual(
            self._zero_arg_main(run, ["run", "--rung", "1", "--surface", "cli"]), 2)


class PackagingArtifacts(unittest.TestCase):
    """Structural guards on the src/ layout that need no wheel build: the
    two-copy policy invariant, the removed parent.parent resolution, and the
    empty runtime-dependency contract. Text-level (not tomllib) so they run on
    the 3.9 floor, where no stdlib TOML parser exists."""

    def test_bundled_policy_byte_identical_to_source(self):
        # The repo keeps two copies of the default policy: policy/default.json
        # (what the in-process test suites read) and src/rung/data/default_policy.json
        # (what ships in the wheel and importlib.resources resolves). There is no
        # build-time copy step in-repo, so this byte-for-byte check is the SOLE
        # guard against the two drifting apart. Read as bytes so whitespace drift
        # is caught, not normalized away.
        self.assertEqual(BUNDLED_POLICY.read_bytes(), SOURCE_POLICY.read_bytes(),
                         "src/rung/data/default_policy.json must stay byte-identical to policy/default.json")

    def test_bundled_schema_byte_identical_to_source(self):
        # The reference schema is documentation-only (gate.py is the true source
        # of enforcement), but it too is kept in two copies: schema/<name> (the
        # canonical repo copy) and src/rung/data/schema/<name> (the wheel-shipped
        # twin, resolved via importlib.resources). No build-time copy step exists
        # in-repo, so this byte-for-byte check is the sole guard against drift.
        self.assertEqual(BUNDLED_SCHEMA.read_bytes(), SOURCE_SCHEMA.read_bytes(),
                         "src/rung/data/schema/evidence-bundle-v2.schema.json must stay "
                         "byte-identical to schema/evidence-bundle-v2.schema.json")

    def test_schema_id_matches_its_published_path(self):
        # The stale-schema bug: the v2 $id resolved to
        # rung-dev.github.io/schema/evidence-bundle-v2.schema.json, but only the
        # old v1 file was published there, so the $id 404'd. This locks the three
        # names that must move together on any version bump: the canonical
        # filename, the $id, and the URL the file is published under. A remote
        # sync check needs the network and cannot live in this offline suite; the
        # rung-dev.github.io repo carries a validate-schema workflow for that side.
        import json
        doc = json.loads(SOURCE_SCHEMA.read_text())
        want = PUBLISHED_SCHEMA_BASE + SCHEMA_NAME
        self.assertEqual(doc.get("$id"), want,
                         f"schema $id must equal its published URL {want!r}")
        self.assertTrue(doc["$id"].endswith("/" + SCHEMA_NAME),
                        "schema $id basename must equal the schema filename")

    # --- gate-pass implies schema-valid, for the bundles rung itself vouches for -
    #
    # The gate is not a validator and this does not make it one. It pins the
    # narrower direction that WAS unpinned: nothing rung produces or ships may
    # gate-pass while violating the schema published at its own $id. Two
    # populations are covered because they are the two rung is accountable for:
    # the worked examples in gate/cases/ (which the README points readers at) and
    # live output from all three emitters (run, run --diff, attest).
    #
    # Known and deliberately NOT closed here: a hand-authored or third-party
    # bundle can still gate-pass while schema-invalid. Measured, on a real
    # producer bundle with the field deleted in place: dropping `claims[].claim`,
    # `claims[].id`, `change.s1`, or `change.repo` all still exit 0, because the
    # gate reads what it needs and ignores the rest. Only `change.producer` blocks,
    # and only because independence is undefined without a lab. Closing that needs
    # a validator inside the gate, which is a separate decision: it would make the
    # schema load-bearing at runtime and has to stay deterministic and fail-closed.
    # Revisit if a second producer (a converter, or another tool writing v2)
    # appears, since that population is exactly the unguarded one.
    def test_subset_validator_detects_a_known_violation(self):
        # Negative control, and it comes first on purpose. The two tests below
        # assert an absence, so a validator that silently found nothing would make
        # them pass vacuously. This proves the walk reaches into an array element
        # via $ref ($defs.claim) and into a nested object (change), which are the
        # two traversals the real checks depend on.
        doc = json.loads(FLAGSHIP.read_text())
        self.assertEqual(_schema_required_violations(doc), [],
                         "the flagship case must be clean before it is mutated")
        for path, mutate, want in (
            ("claims[0].claim", lambda d: d["claims"][0].pop("claim"), "claim"),
            ("claims[0].id", lambda d: d["claims"][0].pop("id"), "id"),
            ("change.repo", lambda d: d["change"].pop("repo"), "repo"),
            ("change.producer.lab", lambda d: d["change"]["producer"].pop("lab"), "lab"),
        ):
            with self.subTest(removed=path):
                bad = json.loads(FLAGSHIP.read_text())
                mutate(bad)
                found = _schema_required_violations(bad)
                self.assertTrue(any(want in v for v in found),
                                f"removing {path} must be reported, got {found}")

    def test_shipped_cases_gate_pass_and_are_schema_valid(self):
        # gate/cases/ are the public worked examples and they also run in the gate
        # suite, so a case that gate-passes while violating the published schema
        # would be rung shipping a counterexample to its own schema.
        import rung.gate as gate
        cases = sorted((REPO / "gate" / "cases").glob("*/bundle.json"))
        self.assertGreaterEqual(len(cases), 5, "expected the shipped case fixtures")
        policy = json.loads(SOURCE_POLICY.read_text())
        checked = 0
        for path in cases:
            with self.subTest(case=path.parent.name):
                doc = json.loads(path.read_text())
                self.assertEqual(_schema_required_violations(doc), [],
                                 f"{path.parent.name} violates the published schema")
                # Only bundles the gate actually PASSES carry the implication; a
                # case that demonstrates a block is still required to be valid
                # (checked above) but says nothing about gate-pass.
                if gate.gate(doc, policy, path.parent)["verdict"] == "pass":
                    checked += 1
        self.assertGreater(checked, 0,
                           "no shipped case gate-passes, so the implication is untested")

    def test_live_producer_output_is_schema_valid(self):
        # All three emitters, because each writes a different shape: a plain run,
        # a --diff run (adds `differential` plus the s0/s1 capture pair), and
        # attest (adds `attestation`, whose required key sits under a oneOf). Each
        # is asserted to gate-pass first, so this is gate-pass implies
        # schema-valid, not merely schema-valid.
        import rung.attest as attest
        import rung.run as run
        with tempfile.TemporaryDirectory() as d:
            tmp = pathlib.Path(d)
            plain, diff = tmp / "plain", tmp / "diff"
            base = ["--rung", "1", "--surface", "cli", "--tier", "low"]
            with _muffle():
                rc = run.main(base + ["--out", str(plain), "--",
                                      sys.executable, "-c", "print('hi')"])
            self.assertEqual(rc, 0, "plain run should gate-pass")
            with _muffle():
                rc = run.main(base + ["--diff", "--out", str(diff), "--",
                                      sys.executable, "-c", "print('a')", ":::",
                                      sys.executable, "-c", "print('b')"])
            self.assertEqual(rc, 0, "--diff run should gate-pass")
            emitted = {"run": plain / "bundle.json", "run --diff": diff / "bundle.json"}
            for label, path in list(emitted.items()):
                with self.subTest(emitter=label):
                    self.assertEqual(
                        _schema_required_violations(json.loads(path.read_text())), [],
                        f"{label} emitted a bundle the published schema rejects")
            # attest amends a bundle and prints it to stdout, so capture rather
            # than read a file.
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = attest.main(["--model", "reviewer-x", "--verdict", "pass",
                                  str(plain / "bundle.json")])
            self.assertEqual(rc, 0, "attest should re-gate to a pass")
            self.assertEqual(
                _schema_required_violations(json.loads(buf.getvalue())), [],
                "attest emitted a bundle the published schema rejects")

    def test_doc_bundle_examples_are_schema_valid(self):
        # This is the one that found something. The skill's "smallest bundle that
        # runs" example omitted change.repo / s0 / s1 and claims[].claim, all four
        # schema-required, so it gate-passed while failing validation against the
        # schema published at its own $id. It also contradicted its own prose a
        # dozen lines below, which lists those exact fields as required. The skill
        # ships in the wheel and `rung skill --install` copies it into an agent's
        # context, so a copied example is a bundle-writing instruction.
        #
        # Scans every markdown doc rung ships for fenced json/jsonc blocks that
        # parse and declare the v2 schema major, so a new example in any of them is
        # covered without registering it here.
        import rung.gate as gate
        docs = [REPO / n for n in ("README.md", "SECURITY.md", "THREAT-MODEL.md",
                                   "VERIFYING-RUNG-WITH-RUNG.md")]
        docs += [REPO / "policy" / "README.md", SOURCE_SKILL / "SKILL.md"]
        docs += sorted((SOURCE_SKILL / "references").glob("*.md"))
        found = 0
        for doc in docs:
            if not doc.exists():
                continue
            blocks = re.findall(r"```(?:json|jsonc)\n(.*?)```", doc.read_text(), re.S)
            for i, block in enumerate(blocks):
                try:
                    parsed = json.loads(block)
                except ValueError:
                    continue  # a truncated or annotated excerpt, not a whole bundle
                if not isinstance(parsed, dict):
                    continue
                if parsed.get("schema") != gate.SCHEMA_MAJOR:
                    continue  # a policy or a verdict, not a bundle
                found += 1
                rel = doc.relative_to(REPO)
                with self.subTest(doc=str(rel), block=i):
                    self.assertEqual(
                        _schema_required_violations(parsed), [],
                        f"{rel} block {i} is a bundle example the published schema "
                        f"rejects; an agent copying it writes an invalid bundle")
        self.assertGreater(found, 0,
                           "no bundle example found in the shipped docs, so this "
                           "check is vacuous (did a fence label or the schema "
                           "major change?)")

    def test_run_output_keys_declared_in_schema_root(self):
        # Regression: `rung run` stamps a top-level `policy_pin`, but the schema
        # root declared additionalProperties:false and did NOT list it, so every
        # bundle rung produces failed validation against the schema published at
        # its own $id. The gate never validates against the schema (it is
        # documentation-only), which is why nothing caught the drift. This locks
        # the narrow invariant that guards it: every top-level key `rung run`
        # emits must be declared in the schema root. It is a root-key containment
        # check, NOT a full JSON-Schema validation (the runtime is stdlib-only and
        # ships no validator); the gate stays the real enforcement.
        import json
        import rung.run as run
        schema = json.loads(SOURCE_SCHEMA.read_text())
        self.assertFalse(schema.get("additionalProperties", True),
                         "root additionalProperties must be false for this guard to bite")
        declared = set(schema["properties"])
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "out"
            with _muffle():
                # A FULL run (not --no-gate) is required: policy_pin is stamped only
                # when a policy is pinned, which happens on the gate path. With
                # --no-gate no policy is resolved, so policy_pin is absent and the
                # test would pass vacuously against even the unfixed schema. A rung-1
                # author low-tier run passes the bundled default policy, so the gate
                # exits 0.
                rc = run.main(["--rung", "1", "--surface", "cli", "--tier", "low",
                               "--out", str(out),
                               "--", sys.executable, "-c", "print('hi')"])
            self.assertEqual(rc, 0, "rung run (rung 1, author, low) should gate-pass and exit 0")
            bundle = json.loads((out / "bundle.json").read_text())
        # Guard against the drift regressing: the stamped policy_pin must be one of
        # the keys the schema root actually declares.
        self.assertIn("policy_pin", bundle,
                      "a full rung run must stamp a top-level policy_pin (the key this test guards)")
        extra = set(bundle) - declared
        self.assertEqual(extra, set(),
                         f"rung run emitted top-level keys the schema root does not declare: {sorted(extra)}")

    def test_bundled_skill_byte_identical_to_source(self):
        # The skill ships in the wheel as src/rung/data/skill/ (what
        # `rung skill` resolves via importlib.resources) and is browsed in-repo as
        # skill/ (the human/source copy the docs link to). No build-time copy step
        # exists, so this tree-walk byte-for-byte check is the sole guard against
        # the two drifting apart. Compare the file SETS and the bytes of each.
        def tree(root):
            return {p.relative_to(root): p.read_bytes()
                    for p in sorted(root.rglob("*")) if p.is_file()}
        src, bundled = tree(SOURCE_SKILL), tree(BUNDLED_SKILL)
        self.assertEqual(set(src), set(bundled),
                         "skill/ and src/rung/data/skill/ must contain the same files")
        for rel, data in src.items():
            self.assertEqual(bundled[rel], data,
                             f"src/rung/data/skill/{rel} must stay byte-identical to skill/{rel}")

    def test_no_parent_parent_policy_resolution(self):
        # US1 AC3: default-policy resolution no longer walks parent.parent from
        # __file__ in either entrypoint (the bug that broke reads after install).
        for name in ("gate.py", "run.py"):
            src = (SRC / "rung" / name).read_text()
            self.assertNotIn(".parent.parent", src,
                             f"{name} must not resolve any path via .parent.parent")

    def test_pyproject_declares_empty_runtime_deps(self):
        # US5 AC2: the runtime is dependency-free forever. A build backend under
        # [build-system].requires is build-time only and does not count.
        text = PYPROJECT.read_text()
        self.assertIsNotNone(
            re.search(r"(?m)^dependencies\s*=\s*\[\s*\]\s*$", text),
            "pyproject.toml [project].dependencies must be an empty list")

    def test_pyproject_declares_posix_only(self):
        # `rung run` kills its probe by process group (os.killpg / SIGKILL), so the
        # witness is POSIX-only. That was undeclared: no OS classifier, no README
        # line, and off-POSIX the AttributeError surfaced as an opaque exit 2. The
        # classifier is the machine-readable half of the declaration (pip and PyPI
        # read it), so it is pinned here; run.py's up-front refusal is pinned in
        # test_run.py.
        text = PYPROJECT.read_text()
        self.assertIn('"Operating System :: POSIX"', text,
                      "pyproject.toml classifiers must declare Operating System :: POSIX")

    def test_pyproject_console_script_entry(self):
        # US3: the installed `rung` command dispatches to rung.cli:main.
        text = PYPROJECT.read_text()
        self.assertIsNotNone(
            re.search(r'(?m)^rung\s*=\s*"rung\.cli:main"\s*$', text),
            "pyproject.toml must declare [project.scripts] rung = \"rung.cli:main\"")

    # --- single-source values and their hand-copied pins ---------------------

    def test_release_version_pins_match_the_package_version(self):
        # __version__ is the single source of truth (hatchling builds the wheel
        # from it), and seven other places restate it by hand. Nothing checked
        # them, so the release checklist lived in a gitignored note; this is the
        # checklist as a test. It goes red the moment __version__ is bumped and a
        # pin is not, which is the point.
        import rung
        for rel, label, pattern in VERSION_PINS:
            text = (REPO / rel).read_text()
            found = re.findall(pattern, text)
            # Anti-vacuity: a moved pin or a stale regex must fail loudly rather
            # than pass by matching nothing.
            self.assertTrue(found, f"{rel}: found no pin for {label} via {pattern!r}")
            for got in found:
                self.assertEqual(got, rung.__version__,
                                 f"{rel} pins {label} at {got}; __version__ is {rung.__version__}")

    def test_no_version_literal_where_the_version_is_derived(self):
        import rung
        for path in VERSION_FREE:
            if not path.exists():
                continue
            self.assertNotIn(rung.__version__, path.read_text(),
                             f"{path.name} must derive the version, never pin it")

    def test_readme_shas_match_the_gate_and_policy_it_ships(self):
        # The README shows a worked verdict with a truncated gate_sha256 and
        # policy_sha256. Both are illustrative but not decorative: they name the
        # exact logic and policy a reader would reproduce, and the gate one had
        # been wrong for a full release. Compare against what the gate actually
        # emits under its bundled default policy, not a reimplementation of how
        # the two hashes are derived.
        #
        # Scoped to README.md on purpose. The same shas appear in
        # gate/cases/*/artifacts/*.stdout, but those are RECORDED EVIDENCE whose
        # bytes the case bundles hash; they preserve what an older gate emitted and
        # must never be rewritten to match today's.
        import rung.gate as gate
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            gate.main([str(FLAGSHIP)])
        verdict = json.loads(buf.getvalue())
        readme = (REPO / "README.md").read_text()
        for key in ("gate_sha256", "policy_sha256"):
            m = re.search(r'"' + key + r'": "([0-9a-f]+)…"', readme)
            self.assertIsNotNone(m, f"README.md no longer shows a truncated {key}")
            shown = m.group(1)
            self.assertTrue(verdict[key].startswith(shown),
                            f"README.md shows {key} {shown}...; the gate emits "
                            f"{verdict[key][:len(shown)]}...")


if __name__ == "__main__":
    unittest.main(verbosity=2)
