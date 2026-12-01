"""Exercise source-derived compiler and permission decisions offline."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from compile_policy import (DEFAULT_POLICY_PATH, PolicyValidationError,
                            build_artifacts, compile_policy, validate_policy)
from role_registry import load_role_registry_snapshot, parse_role_registry, resolve_role
from runtime_permissions import effective_role_tool_allow, role_tool_allowed


class CompilerTests(unittest.TestCase):
    def setUp(self):
        self.valid = validate_policy()
        self.policy = copy.deepcopy(self.valid.data)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "EXAMPLE_SOUL.md"
        self.source.write_bytes(self.valid.source_bytes)
        self.path = self.root / "example.policy.json"

    def write_policy(self):
        self.path.write_text(json.dumps(self.policy), encoding="utf-8")
        return self.path

    def test_exact_coverage(self):
        self.assertEqual(self.valid.report["coverage"]["covered_lines"], 3)
        self.assertTrue(self.valid.report["coverage"]["all_lines_covered_once"])
        self.assertEqual(self.valid.line_to_rule_ids[2], ("catalog.review",))

    def test_artifacts_stable_and_role_specific(self):
        a = build_artifacts(self.valid)
        b = build_artifacts(validate_policy(self.write_policy()))
        self.assertEqual(a, b)
        self.assertEqual(len(a), 4)
        reviewer = json.loads(a["contracts/reviewer.contract.json"])
        self.assertEqual(reviewer["rule_ids"], ["catalog.read", "catalog.review"])
        self.assertEqual(reviewer["source"]["sha256"],
                         hashlib.sha256(self.valid.source_bytes).hexdigest())
        self.assertEqual(reviewer["role_registry"]["sha256"],
                         parse_role_registry(self.policy).digest)
        self.assertNotIn("catalog.result", reviewer["rule_ids"])

    def test_check_does_not_write(self):
        destination = self.root / "out"
        report = compile_policy(self.write_policy(), destination, check=True)
        self.assertFalse(report["written"])
        self.assertFalse(destination.exists())

    def test_write_matches_memory(self):
        destination = self.root / "out"
        compile_policy(self.write_policy(), destination)
        self.assertEqual({str(p.relative_to(destination).as_posix()): p.read_bytes()
                          for p in destination.rglob("*.json")},
                         build_artifacts(self.valid))

    def test_source_tamper_rejected(self):
        self.source.write_bytes(self.valid.source_bytes.replace(b"Read", b"Edit", 1))
        with self.assertRaisesRegex(PolicyValidationError, "sha256 mismatch"):
            validate_policy(self.write_policy())

    def test_source_override_must_match(self):
        self.source.write_bytes(b"unrelated\n")
        with self.assertRaisesRegex(PolicyValidationError, "sha256 mismatch"):
            validate_policy(DEFAULT_POLICY_PATH, source_override=self.source)

    def test_gap_rejected(self):
        self.policy["rules"][2]["source_lines"] = [[2, 2]]
        with self.assertRaisesRegex(PolicyValidationError, "coverage has gaps"):
            validate_policy(self.write_policy())

    def test_duplicate_coverage_rejected(self):
        self.policy["rules"][0]["source_lines"] = [[1, 2]]
        with self.assertRaisesRegex(PolicyValidationError, "duplicate lines"):
            validate_policy(self.write_policy())

    def test_duplicate_rule_id_rejected(self):
        self.policy["rules"][1]["id"] = self.policy["rules"][0]["id"]
        with self.assertRaisesRegex(PolicyValidationError, "duplicate rule id"):
            validate_policy(self.write_policy())

    def test_unknown_role_rejected(self):
        self.policy["rules"][0]["roles"] = ["missing"]
        with self.assertRaisesRegex(PolicyValidationError, "unique supported roles"):
            validate_policy(self.write_policy())

    def test_prompt_escape_rejected(self):
        self.policy["roles"]["reviewer"]["prompt"] = "../outside.md"
        with self.assertRaisesRegex(PolicyValidationError, "stay inside"):
            validate_policy(self.write_policy())

    def test_default_registry_source_binding(self):
        self.write_policy()
        with patch("role_registry.DEFAULT_POLICY_PATH", self.path):
            self.assertEqual(load_role_registry_snapshot().digest,
                             parse_role_registry(self.policy).digest)
            self.source.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "content mismatch"):
                load_role_registry_snapshot()


class RegistryPermissionTests(unittest.TestCase):
    def setUp(self):
        self.data = validate_policy().data
        self.snapshot = parse_role_registry(self.data)
        self.caps = {"catalog": ["read_entry", "record_check", "write_entry"]}
        self.host = ["read_entry", "write_entry"]

    def grant(self, role, capabilities=("catalog",), host=("read_entry", "write_entry")):
        return effective_role_tool_allow(role, capabilities, self.caps, host,
                                         snapshot=self.snapshot)

    def test_aliases_and_routes(self):
        self.assertEqual(resolve_role("INSPECTOR", self.snapshot), "reviewer")
        self.assertEqual(resolve_role("catalog-job", self.snapshot), "worker")
        self.assertEqual(resolve_role("unknown", self.snapshot), "")

    def test_alias_shadow_rejected(self):
        self.data["role_registry"]["aliases"]["worker"] = "reviewer"
        with self.assertRaisesRegex(ValueError, "shadows canonical"):
            parse_role_registry(self.data)

    def test_alias_unknown_target_rejected(self):
        self.data["role_registry"]["aliases"]["inspector"] = "missing"
        with self.assertRaisesRegex(ValueError, "not a canonical role"):
            parse_role_registry(self.data)

    def test_allow_deny_overlap_rejected(self):
        self.data["roles"]["reviewer"]["runtime_tool_permissions"]["allow"].append("write_entry")
        with self.assertRaisesRegex(ValueError, "overlap"):
            parse_role_registry(self.data)

    def test_capability_expansion_deny_wins(self):
        self.assertEqual(self.grant("reviewer", host=self.caps["catalog"]),
                         frozenset({"read_entry", "record_check"}))

    def test_host_intersection(self):
        self.assertEqual(self.grant("reviewer"), frozenset({"read_entry"}))
        self.assertEqual(self.grant("worker", host=[]), frozenset())

    def test_explicit_allow_needs_capability(self):
        self.caps["catalog"] = ["write_entry"]
        self.assertEqual(self.grant("worker", host=self.host), frozenset())

    def test_unknown_or_malformed_capability_denied(self):
        for value in (["unknown"], "catalog", None, [""]):
            with self.subTest(value=value):
                self.assertEqual(self.grant("worker", capabilities=value), frozenset())

    def test_malformed_host_denied(self):
        self.assertEqual(self.grant("worker", host="read_entry"), frozenset())

    def test_root_requires_host(self):
        self.assertEqual(self.grant("root", host=None), frozenset())
        self.assertEqual(self.grant("root", capabilities=(), host=self.host),
                         frozenset({"read_entry"}))

    def test_unknown_role_denied(self):
        self.assertEqual(self.grant("missing"), frozenset())

    def test_single_tool_decision(self):
        self.assertFalse(role_tool_allowed("reviewer", "write_entry",
                         ["catalog"], self.caps, self.host, snapshot=self.snapshot))
        self.assertTrue(role_tool_allowed("reviewer", "read_entry",
                        ["catalog"], self.caps, self.host, snapshot=self.snapshot))


if __name__ == "__main__":
    unittest.main()
