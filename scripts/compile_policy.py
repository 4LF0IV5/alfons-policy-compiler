"""Compile the versioned SOUL policy into deterministic role contracts.

The compiler intentionally has no runtime or network dependencies.  The
generated files are evidence-bearing build artifacts; writing them does not
wire the policy into hermes-agent.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


SCHEMA_VERSION = "1.1.0"
CONTRACT_SCHEMA_VERSION = "1.1.0"
POLICY_FILE_NAME = "example.policy.json"
SCRIPT_DIR = Path(__file__).resolve().parent
PLUGIN_DIR = SCRIPT_DIR.parent
DEFAULT_POLICY_PATH = PLUGIN_DIR / "policy" / POLICY_FILE_NAME
DEFAULT_OUTPUT_DIR = PLUGIN_DIR / "policy" / "generated"
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))
from role_registry import parse_role_registry  # noqa: E402


def _role_order(data: dict[str, Any]) -> tuple[str, ...]:
    roles = data.get("roles")
    return tuple(roles) if isinstance(roles, dict) else ()


# Compatibility export; validation and generation use the policy being read.
try:
    ROLE_ORDER = _role_order(json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8")))
except (OSError, json.JSONDecodeError):
    ROLE_ORDER = ()
RULE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]+$")
ENFORCEMENT_MODES = {"must", "must_not", "prefer", "observe"}


class PolicyValidationError(ValueError):
    """A policy or source failed validation."""

    def __init__(self, errors: Iterable[str]):
        self.errors = tuple(str(error) for error in errors)
        super().__init__("; ".join(self.errors))


@dataclass(frozen=True)
class ValidatedPolicy:
    """Validated policy plus the source facts used to compile it."""

    policy_path: Path
    source_path: Path
    data: dict[str, Any]
    source_bytes: bytes
    source_lines: tuple[str, ...]
    line_to_rule_ids: dict[int, tuple[str, ...]]
    report: dict[str, Any]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_string_list(value: Any, location: str, errors: list[str]) -> None:
    if not isinstance(value, list) or not value or not all(_nonempty_string(item) for item in value):
        errors.append(f"{location} must be a non-empty list of strings")


def _validate_enforcement(value: Any, location: str, errors: list[str]) -> None:
    if not isinstance(value, dict):
        errors.append(f"{location} must be an object")
        return
    for field in ("mode", "hook", "on_violation"):
        if not _nonempty_string(value.get(field)):
            errors.append(f"{location}.{field} must be a non-empty string")
    if value.get("mode") not in ENFORCEMENT_MODES:
        errors.append(f"{location}.mode must be one of {sorted(ENFORCEMENT_MODES)}")


def _validate_test(value: Any, location: str, errors: list[str]) -> None:
    if not isinstance(value, dict):
        errors.append(f"{location} must be an object")
        return
    for field in ("id", "assertion", "evidence"):
        if not _nonempty_string(value.get(field)):
            errors.append(f"{location}.{field} must be a non-empty string")


def _newline_style(raw: bytes) -> str:
    crlf_count = raw.count(b"\r\n")
    bare_cr_count = raw.replace(b"\r\n", b"").count(b"\r")
    bare_lf_count = raw.replace(b"\r\n", b"").count(b"\n")
    if crlf_count and not bare_cr_count and not bare_lf_count:
        return "crlf"
    if bare_cr_count and not crlf_count and not bare_lf_count:
        return "cr"
    if bare_lf_count and not crlf_count and not bare_cr_count:
        return "lf"
    if not raw:
        return "none"
    return "mixed"


def _load_policy(policy_path: Path) -> dict[str, Any]:
    try:
        raw = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyValidationError([f"cannot read policy: {exc}"]) from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyValidationError([f"policy is not valid JSON: {exc.msg} at line {exc.lineno}"]) from exc
    if not isinstance(data, dict):
        raise PolicyValidationError(["policy root must be an object"])
    return data


def _validate_schema(data: dict[str, Any]) -> tuple[list[str], dict[int, tuple[str, ...]]]:
    errors: list[str] = []
    try:
        parse_role_registry(data)
    except (TypeError, ValueError) as exc:
        errors.append(str(exc))
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    if not _nonempty_string(data.get("policy_id")):
        errors.append("policy_id must be a non-empty string")
    if not _nonempty_string(data.get("policy_version")):
        errors.append("policy_version must be a non-empty string")

    source = data.get("source")
    source_fields = (
        "path",
        "path_kind",
        "version",
        "sha256",
        "bytes",
        "line_count",
        "encoding",
        "newline",
        "final_newline",
        "line_numbering",
    )
    if not isinstance(source, dict):
        errors.append("source must be an object")
        source = {}
    for field in source_fields:
        if field not in source:
            errors.append(f"source.{field} is required")
    for field in ("path", "path_kind", "version", "encoding", "newline", "line_numbering"):
        if field in source and not _nonempty_string(source.get(field)):
            errors.append(f"source.{field} must be a non-empty string")
    if not isinstance(source.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", source.get("sha256", "")):
        errors.append("source.sha256 must be 64 lowercase hexadecimal characters")
    if not _is_int(source.get("bytes")) or source.get("bytes", 0) < 0:
        errors.append("source.bytes must be a non-negative integer")
    if not _is_int(source.get("line_count")) or source.get("line_count", 0) < 1:
        errors.append("source.line_count must be a positive integer")
    if source.get("encoding") != "utf-8":
        errors.append("source.encoding must be utf-8")
    if source.get("newline") not in {"lf", "crlf", "cr", "mixed", "none"}:
        errors.append("source.newline must be a known newline style")
    if not isinstance(source.get("final_newline"), bool):
        errors.append("source.final_newline must be boolean")

    roles = data.get("roles")
    if not isinstance(roles, dict):
        errors.append("roles must be an object")
        roles = {}
    role_order = _role_order(data)
    for role in role_order:
        role_data = roles.get(role)
        location = f"roles.{role}"
        if not isinstance(role_data, dict):
            errors.append(f"{location} must be an object")
            continue
        if not _nonempty_string(role_data.get("description")):
            errors.append(f"{location}.description must be a non-empty string")
        if not _is_int(role_data.get("priority")) or role_data.get("priority", 0) < 1:
            errors.append(f"{location}.priority must be a positive integer")
        if not _nonempty_string(role_data.get("runtime_hook")):
            errors.append(f"{location}.runtime_hook must be a non-empty string")
        _validate_string_list(role_data.get("requirements"), f"{location}.requirements", errors)
        for field in ("objective", "failure_stop_retry", "prompt"):
            if not _nonempty_string(role_data.get(field)):
                errors.append(f"{location}.{field} must be a non-empty string")
        for field in ("scope", "non_goals", "procedure", "output_evidence"):
            _validate_string_list(role_data.get(field), f"{location}.{field}", errors)
        permissions = role_data.get("tool_permissions")
        if not isinstance(permissions, dict):
            errors.append(f"{location}.tool_permissions must be an object")
        else:
            _validate_string_list(permissions.get("allow"), f"{location}.tool_permissions.allow", errors)
            _validate_string_list(permissions.get("deny"), f"{location}.tool_permissions.deny", errors)
            if not _nonempty_string(permissions.get("enforcement")):
                errors.append(f"{location}.tool_permissions.enforcement must be a non-empty string")
        qualification = role_data.get("qualification")
        if not isinstance(qualification, dict):
            errors.append(f"{location}.qualification must be an object")
        else:
            if qualification.get("role") != role:
                errors.append(f"{location}.qualification.role must match {role}")
            if qualification.get("independent") is not True:
                errors.append(f"{location}.qualification.independent must be true")
            for field in ("source", "route"):
                if not _nonempty_string(qualification.get(field)):
                    errors.append(f"{location}.qualification.{field} must be a non-empty string")
        _validate_enforcement(role_data.get("enforcement"), f"{location}.enforcement", errors)
        _validate_test(role_data.get("test"), f"{location}.test", errors)
        prompt = role_data.get("prompt")
        if _nonempty_string(prompt):
            prompt_path = (PLUGIN_DIR / prompt).resolve()
            try:
                prompt_path.relative_to(PLUGIN_DIR.resolve())
            except ValueError:
                errors.append(f"{location}.prompt must stay inside the plugin directory")
            else:
                if not prompt_path.is_file():
                    errors.append(f"{location}.prompt file does not exist: {prompt}")

    rules = data.get("rules")
    line_to_rule_ids: dict[int, list[str]] = {}
    if not isinstance(rules, list) or not rules:
        errors.append("rules must be a non-empty list")
        rules = []
    seen_rule_ids: set[str] = set()
    line_count = source.get("line_count") if _is_int(source.get("line_count")) else None
    for index, rule in enumerate(rules):
        location = f"rules[{index}]"
        if not isinstance(rule, dict):
            errors.append(f"{location} must be an object")
            continue
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not RULE_ID_PATTERN.fullmatch(rule_id):
            errors.append(f"{location}.id must be a stable lowercase identifier")
            rule_id = f"<invalid-{index}>"
        elif rule_id in seen_rule_ids:
            errors.append(f"duplicate rule id: {rule_id}")
        seen_rule_ids.add(rule_id)
        source_lines = rule.get("source_lines")
        if not isinstance(source_lines, list) or not source_lines:
            errors.append(f"{location}.source_lines must be a non-empty list of [start, end] ranges")
        else:
            for range_index, line_range in enumerate(source_lines):
                range_location = f"{location}.source_lines[{range_index}]"
                if (
                    not isinstance(line_range, list)
                    or len(line_range) != 2
                    or not _is_int(line_range[0])
                    or not _is_int(line_range[1])
                ):
                    errors.append(f"{range_location} must contain two integers")
                    continue
                start, end = line_range
                if start > end:
                    errors.append(f"{range_location} start must not exceed end")
                    continue
                if line_count is not None and (start < 1 or end > line_count):
                    errors.append(f"{range_location} must stay within source lines 1..{line_count}")
                    continue
                for line_number in range(start, end + 1):
                    line_to_rule_ids.setdefault(line_number, []).append(str(rule_id))
        roles_value = rule.get("roles")
        if (
            not isinstance(roles_value, list)
            or not roles_value
            or not all(isinstance(role, str) and role in role_order for role in roles_value)
            or len(set(roles_value)) != len(roles_value)
        ):
            errors.append(f"{location}.roles must be a non-empty list of unique supported roles")
        if not _is_int(rule.get("priority")) or rule.get("priority", 0) < 1:
            errors.append(f"{location}.priority must be a positive integer")
        if not _nonempty_string(rule.get("summary")):
            errors.append(f"{location}.summary must be a non-empty string")
        _validate_string_list(rule.get("requirements"), f"{location}.requirements", errors)
        _validate_enforcement(rule.get("enforcement"), f"{location}.enforcement", errors)
        _validate_test(rule.get("test"), f"{location}.test", errors)

    if line_count is not None:
        gaps = [line for line in range(1, line_count + 1) if line not in line_to_rule_ids]
        duplicates = sorted(line for line, owners in line_to_rule_ids.items() if len(owners) > 1)
        if gaps:
            errors.append(f"source coverage has gaps: {gaps}")
        if duplicates:
            errors.append(f"source coverage has duplicate lines: {duplicates}")
    for role in role_order:
        if isinstance(roles.get(role), dict):
            assigned = [
                rule.get("id")
                for rule in rules
                if isinstance(rule, dict) and role in rule.get("roles", [])
            ]
            contract_mode = roles[role].get("contract_mode", "rule_based")
            if contract_mode not in {"rule_based", "policy_only"}:
                errors.append(f"roles.{role}.contract_mode must be rule_based or policy_only")
            elif contract_mode == "policy_only" and assigned:
                errors.append(f"policy-only role {role} must not be assigned source rules")
            elif contract_mode != "policy_only" and not assigned:
                errors.append(f"role {role} has no assigned rules")

    return errors, {line: tuple(rule_ids) for line, rule_ids in line_to_rule_ids.items()}


def _resolve_source_path(policy_path: Path, source_metadata: dict[str, Any], source_override: Path | None) -> Path:
    if source_override is not None:
        return source_override.expanduser().resolve()
    source_path = Path(str(source_metadata["path"]))
    if not source_path.is_absolute():
        source_path = policy_path.parent / source_path
    return source_path.resolve()


def validate_policy(
    policy_path: Path | str = DEFAULT_POLICY_PATH,
    source_override: Path | str | None = None,
) -> ValidatedPolicy:
    """Load and validate one policy, its source hash and complete line coverage."""

    resolved_policy_path = Path(policy_path).expanduser().resolve()
    data = _load_policy(resolved_policy_path)
    schema_errors, line_to_rule_ids = _validate_schema(data)
    if schema_errors:
        raise PolicyValidationError(schema_errors)

    source_metadata = data["source"]
    resolved_override = Path(source_override) if source_override is not None else None
    source_path = _resolve_source_path(resolved_policy_path, source_metadata, resolved_override)
    try:
        source_bytes = source_path.read_bytes()
    except OSError as exc:
        raise PolicyValidationError([f"cannot read source: {exc}"]) from exc
    try:
        source_text = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyValidationError([f"source is not valid UTF-8: {exc}"]) from exc
    source_lines = tuple(source_text.splitlines())
    actual_sha256 = hashlib.sha256(source_bytes).hexdigest()
    actual_newline = _newline_style(source_bytes)
    actual_final_newline = source_bytes.endswith((b"\n", b"\r"))
    source_errors: list[str] = []
    if actual_sha256 != source_metadata["sha256"]:
        source_errors.append(
            f"source sha256 mismatch: expected {source_metadata['sha256']}, got {actual_sha256}"
        )
    if len(source_bytes) != source_metadata["bytes"]:
        source_errors.append(
            f"source byte count mismatch: expected {source_metadata['bytes']}, got {len(source_bytes)}"
        )
    if len(source_lines) != source_metadata["line_count"]:
        source_errors.append(
            f"source line count mismatch: expected {source_metadata['line_count']}, got {len(source_lines)}"
        )
    if actual_newline != source_metadata["newline"]:
        source_errors.append(
            f"source newline mismatch: expected {source_metadata['newline']}, got {actual_newline}"
        )
    if actual_final_newline != source_metadata["final_newline"]:
        source_errors.append(
            f"source final newline mismatch: expected {source_metadata['final_newline']}, got {actual_final_newline}"
        )
    if source_errors:
        raise PolicyValidationError(source_errors)

    line_count = len(source_lines)
    gaps = [line for line in range(1, line_count + 1) if line not in line_to_rule_ids]
    duplicates = sorted(line for line, owners in line_to_rule_ids.items() if len(owners) > 1)
    if gaps or duplicates:
        coverage_errors = []
        if gaps:
            coverage_errors.append(f"source coverage has gaps: {gaps}")
        if duplicates:
            coverage_errors.append(f"source coverage has duplicate lines: {duplicates}")
        raise PolicyValidationError(coverage_errors)

    role_report: dict[str, dict[str, Any]] = {}
    for role in _role_order(data):
        rule_ids = [rule["id"] for rule in data["rules"] if role in rule["roles"]]
        role_report[role] = {"rule_count": len(rule_ids), "rule_ids": rule_ids}
    report = {
        "ok": True,
        "schema": {
            "version": data["schema_version"],
            "valid": True,
        },
        "policy": {
            "id": data["policy_id"],
            "version": data["policy_version"],
        },
        "source": {
            "path": source_metadata["path"],
            "sha256": actual_sha256,
            "bytes": len(source_bytes),
            "line_count": line_count,
            "encoding": source_metadata["encoding"],
            "newline": actual_newline,
            "final_newline": actual_final_newline,
        },
        "coverage": {
            "expected_lines": line_count,
            "covered_lines": len(line_to_rule_ids),
            "gaps": [],
            "duplicates": [],
            "rule_count": len(data["rules"]),
            "all_lines_covered_once": True,
        },
        "roles": role_report,
    }
    return ValidatedPolicy(
        policy_path=resolved_policy_path,
        source_path=source_path,
        data=data,
        source_bytes=source_bytes,
        source_lines=source_lines,
        line_to_rule_ids=line_to_rule_ids,
        report=report,
    )


def _canonical_json(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build_artifacts(validated: ValidatedPolicy) -> dict[str, bytes]:
    """Build every generated file in stable role and line order."""

    data = validated.data
    source = data["source"]
    contract_source = {
        "path": source["path"],
        "sha256": source["sha256"],
        "bytes": source["bytes"],
        "line_count": source["line_count"],
        "encoding": source["encoding"],
        "newline": source["newline"],
        "final_newline": source["final_newline"],
        "line_numbering": source["line_numbering"],
    }
    artifacts: dict[str, bytes] = {}
    rules = data["rules"]
    role_order = _role_order(data)
    registry = parse_role_registry(data)
    for role in role_order:
        matching_rules = [rule for rule in rules if role in rule["roles"]]
        contract = {
            "contract_schema_version": CONTRACT_SCHEMA_VERSION,
            "generated_by": "compile_policy.py",
            "determinism": {
                "json": "UTF-8, sorted keys, two-space indentation",
                "ordering": "registry role order and source rule order",
                "timestamps": False,
            },
            "policy": {
                "id": data["policy_id"],
                "version": data["policy_version"],
                "schema_version": data["schema_version"],
            },
            "source": contract_source,
            "role": role,
            "role_registry": {
                "schema_version": data["role_registry"]["schema_version"],
                "version": registry.version,
                "sha256": registry.digest,
            },
            "role_policy": data["roles"][role],
            "rule_ids": [rule["id"] for rule in matching_rules],
            "rules": matching_rules,
        }
        artifacts[f"contracts/{role}.contract.json"] = _canonical_json(contract)

    coverage_lines = []
    for line_number in range(1, len(validated.source_lines) + 1):
        rule_ids = list(validated.line_to_rule_ids[line_number])
        roles = [
            role
            for role in role_order
            if any(role in rule["roles"] for rule in rules if rule["id"] in rule_ids)
        ]
        coverage_lines.append({"line": line_number, "rule_ids": rule_ids, "roles": roles})
    coverage_matrix = {
        "coverage_schema_version": CONTRACT_SCHEMA_VERSION,
        "generated_by": "compile_policy.py",
        "policy": {
            "id": data["policy_id"],
            "version": data["policy_version"],
            "schema_version": data["schema_version"],
        },
        "source": contract_source,
        "summary": validated.report["coverage"],
        "lines": coverage_lines,
    }
    artifacts["coverage-matrix.json"] = _canonical_json(coverage_matrix)
    return artifacts


def compile_policy(
    policy_path: Path | str = DEFAULT_POLICY_PATH,
    output_dir: Path | str = DEFAULT_OUTPUT_DIR,
    check: bool = False,
    source_override: Path | str | None = None,
) -> dict[str, Any]:
    """Validate and compile, optionally keeping the operation write-free."""

    validated = validate_policy(policy_path, source_override=source_override)
    artifacts = build_artifacts(validated)
    output_path = Path(output_dir).expanduser().resolve()
    if not check:
        for relative_path, content in artifacts.items():
            target = output_path / relative_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    report = dict(validated.report)
    report.update(
        {
            "mode": "check" if check else "write",
            "written": not check,
            "artifacts": {
                "output_directory": output_path.as_posix(),
                "files": sorted(artifacts),
                "count": len(artifacts),
            },
        }
    )
    return report


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--source", type=Path, default=None, help="optional source override with the same expected hash")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--check", action="store_true", help="validate and compile in memory without writing files")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    try:
        report = compile_policy(
            policy_path=args.policy,
            output_dir=args.output_dir,
            check=args.check,
            source_override=args.source,
        )
    except PolicyValidationError as exc:
        report = {
            "ok": False,
            "mode": "check" if args.check else "write",
            "policy_file": Path(args.policy).expanduser().resolve().as_posix(),
            "errors": list(exc.errors),
        }
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
