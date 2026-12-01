"""Deterministic, write-free demonstration with synthetic data only."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from compile_policy import build_artifacts, validate_policy
from role_registry import load_role_registry_snapshot
from runtime_permissions import effective_role_tool_allow


def main():
    validated = validate_policy()
    artifacts = build_artifacts(validated)
    snapshot = load_role_registry_snapshot()
    caps = {"catalog": ["read_entry", "write_entry", "record_check"]}
    host = ["read_entry", "write_entry"]
    print(json.dumps({
        "coverage": validated.report["coverage"],
        "artifact_sha256": {name: hashlib.sha256(raw).hexdigest()
                            for name, raw in sorted(artifacts.items())},
        "grants": {
            "reviewer": sorted(effective_role_tool_allow(
                "inspector", ["catalog"], caps, host, snapshot=snapshot)),
            "worker": sorted(effective_role_tool_allow(
                "worker", ["catalog"], caps, host, snapshot=snapshot)),
            "root_missing_host": sorted(effective_role_tool_allow(
                "root", ["catalog"], caps, snapshot=snapshot)),
        },
        "executed": False,
    }, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
