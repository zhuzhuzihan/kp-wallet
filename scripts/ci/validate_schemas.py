#!/usr/bin/env python3
"""Validate KP Wallet JSON Schemas and JSON test-vector fixtures.

Gate contract (run by the `schema` job in .github/workflows/ci.yml):

1. Every ``signer/docs/**/*.schema.json`` file is parsed strictly, declares
   JSON Schema Draft 2020-12, has a unique ``$id``, contains no external
   ``$ref`` (validation must stay offline), and passes
   ``Draft202012Validator.check_schema``.
2. The four canonical protocol schemas must exist:
   - signer/docs/envelope.schema.json
   - signer/docs/protocol/sign-request.schema.json
   - signer/docs/protocol/sign-response.schema.json
   - signer/docs/protocol/watch-only.schema.json
3. Every ``*.json`` file under the vector directories (if present) is parsed
   strictly (UTF-8, no duplicate object keys, no NaN/Infinity). Missing vector
   directories are skipped, not an error.
4. A fixture opts into schema validation by carrying a marker key:
   - ``"$schema": "<schema $id>"`` (e.g. https://schemas.local/kp-wallet/envelope-v1.json), or
   - ``"schema": "<schema file>"`` (path relative to signer/docs or basename,
     e.g. "envelope.schema.json" or "protocol/sign-request.schema.json").
   The marker key is removed before validating the remaining object. Fixtures
   without a marker are treated as KAT/vector data and are only parsed;
   negative vectors must not carry a marker unless they are expected to
   satisfy the schema.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

try:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError
except ImportError as exc:  # pragma: no cover - dependency error path
    print(f"ERROR: jsonschema is required (pip install jsonschema==4.23.0): {exc}", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_ROOT = ROOT / "signer" / "docs"
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

EXPECTED_SCHEMAS = (
    "signer/docs/envelope.schema.json",
    "signer/docs/protocol/sign-request.schema.json",
    "signer/docs/protocol/sign-response.schema.json",
    "signer/docs/protocol/watch-only.schema.json",
)

# Directories are optional: absent directories are reported and skipped.
VECTOR_DIRS = (
    ROOT / "crates" / "wallet-core" / "tests" / "vectors",
    ROOT / "crates" / "wallet-protocol" / "tests" / "vectors",
    ROOT / "crates" / "wallet-cbor" / "tests" / "vectors",
)


class StrictJSONError(ValueError):
    """Raised when a JSON file violates the strict parsing rules."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise StrictJSONError(f"duplicate object key {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise StrictJSONError(f"non-standard JSON constant {token!r}")


def load_json_strict(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJSONError(f"not valid UTF-8: {exc}") from exc
    if not text.strip():
        raise StrictJSONError("empty file")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise StrictJSONError(
            f"invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}"
        ) from exc


def iter_refs(node: Any) -> Iterable[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield value
            else:
                yield from iter_refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from iter_refs(item)


class SchemaInfo:
    def __init__(
        self,
        path: Path,
        rel: str,
        schema_id: str,
        schema: dict[str, Any],
        validator: Draft202012Validator,
    ) -> None:
        self.path = path
        self.rel = rel
        self.schema_id = schema_id
        self.schema = schema
        self.validator = validator


def build_schema_registry(
    errors: list[str],
) -> tuple[list[SchemaInfo], Callable[[str], Optional[SchemaInfo]]]:
    for rel in EXPECTED_SCHEMAS:
        if not (ROOT / rel).is_file():
            errors.append(f"missing canonical schema: {rel}")

    schema_paths = sorted(SCHEMA_ROOT.rglob("*.schema.json")) if SCHEMA_ROOT.is_dir() else []
    if not schema_paths:
        errors.append(f"no *.schema.json files found under {SCHEMA_ROOT.relative_to(ROOT).as_posix()}")

    infos: list[SchemaInfo] = []
    by_id: dict[str, SchemaInfo] = {}
    by_rel: dict[str, SchemaInfo] = {}
    by_docs_rel: dict[str, SchemaInfo] = {}
    by_base: dict[str, SchemaInfo] = {}
    ambiguous_base: set[str] = set()

    for path in schema_paths:
        rel = path.relative_to(ROOT).as_posix()
        try:
            schema = load_json_strict(path)
        except StrictJSONError as exc:
            errors.append(f"{rel}: {exc}")
            continue
        if not isinstance(schema, dict):
            errors.append(f"{rel}: schema must be a JSON object")
            continue

        declared = schema.get("$schema")
        if not isinstance(declared, str) or declared.rstrip("#") != DRAFT_2020_12:
            errors.append(f"{rel}: $schema must be {DRAFT_2020_12!r}, got {declared!r}")

        schema_id = schema.get("$id")
        if not isinstance(schema_id, str) or not schema_id:
            errors.append(f"{rel}: schema must declare a non-empty string $id")
            schema_id = ""

        if schema_id:
            existing = by_id.get(schema_id)
            if existing is not None:
                errors.append(f"{rel}: duplicate $id {schema_id!r} (also used by {existing.rel})")

        for ref in iter_refs(schema):
            if not ref.startswith("#"):
                errors.append(
                    f"{rel}: external $ref {ref!r} is not allowed; inline the referenced definition"
                )

        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as exc:
            errors.append(f"{rel}: invalid Draft 2020-12 schema: {exc.message}")
            continue

        if not schema_id:
            continue

        validator = Draft202012Validator(schema)
        info = SchemaInfo(path=path, rel=rel, schema_id=schema_id, schema=schema, validator=validator)
        infos.append(info)

        if schema_id not in by_id:
            by_id[schema_id] = info
        by_rel[rel] = info
        try:
            by_docs_rel[path.relative_to(SCHEMA_ROOT).as_posix()] = info
        except ValueError:
            pass
        base = path.name
        if base in by_base:
            ambiguous_base.add(base)
        else:
            by_base[base] = info

        print(f"[ok] schema {rel}: Draft 2020-12 valid ($id={schema_id})")

    for base in ambiguous_base:
        by_base.pop(base, None)

    def resolve(ref: str) -> Optional[SchemaInfo]:
        normalized = ref.rstrip("#")
        if normalized in by_id:
            return by_id[normalized]
        cleaned = ref[2:] if ref.startswith("./") else ref
        if cleaned in by_rel:
            return by_rel[cleaned]
        if cleaned in by_docs_rel:
            return by_docs_rel[cleaned]
        base = cleaned.rsplit("/", 1)[-1]
        if base in by_base:
            return by_base[base]
        return None

    return infos, resolve


def extract_marked_instance(
    data: Any, resolve: Callable[[str], Optional[SchemaInfo]]
) -> Optional[tuple[SchemaInfo, Any]]:
    if not isinstance(data, dict):
        return None

    for key in ("$schema", "schema"):
        if key not in data:
            continue
        marker = data[key]
        if not isinstance(marker, str):
            if key == "schema":
                raise StrictJSONError(
                    f"schema marker must be a string, got {type(marker).__name__}"
                )
            continue
        info = resolve(marker)
        if info is None:
            if key == "schema":
                raise StrictJSONError(f"unknown schema marker {marker!r}")
            # An ordinary "$schema" annotation that is not one of our schema
            # $ids is treated as data, not as an opt-in marker.
            continue
        instance = {k: v for k, v in data.items() if k != key}
        return info, instance

    return None


def validate_vectors(
    errors: list[str], resolve: Callable[[str], Optional[SchemaInfo]]
) -> tuple[int, int]:
    total_files = 0
    validated_fixtures = 0

    for vdir in VECTOR_DIRS:
        rel_dir = vdir.relative_to(ROOT).as_posix()
        if not vdir.is_dir():
            print(f"[skip] {rel_dir}: directory not present")
            continue

        files = sorted(p for p in vdir.rglob("*.json") if p.is_file())
        print(f"[info] {rel_dir}: parsing {len(files)} JSON file(s)")
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            total_files += 1
            try:
                data = load_json_strict(path)
            except StrictJSONError as exc:
                errors.append(f"{rel}: {exc}")
                continue

            try:
                marked = extract_marked_instance(data, resolve)
            except StrictJSONError as exc:
                errors.append(f"{rel}: {exc}")
                continue

            if marked is None:
                continue

            info, instance = marked
            fixture_errors = sorted(
                info.validator.iter_errors(instance),
                key=lambda e: ([str(part) for part in e.absolute_path], e.message),
            )
            if fixture_errors:
                for err in fixture_errors[:10]:
                    errors.append(
                        f"{rel}: failed {info.rel} at {err.json_path}: {err.message}"
                    )
                if len(fixture_errors) > 10:
                    errors.append(
                        f"{rel}: ... and {len(fixture_errors) - 10} more validation error(s)"
                    )
            else:
                validated_fixtures += 1
                print(f"[ok] fixture {rel}: valid against {info.rel}")

    return total_files, validated_fixtures


def main() -> int:
    errors: list[str] = []
    infos, resolve = build_schema_registry(errors)
    total_files, validated_fixtures = validate_vectors(errors, resolve)

    if errors:
        print("", file=sys.stderr)
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"\nFAILED: {len(errors)} error(s); schemas={len(infos)}, "
            f"vector_files={total_files}, schema_validated_fixtures={validated_fixtures}",
            file=sys.stderr,
        )
        return 1

    print(
        f"\nOK: {len(infos)} schema(s) valid Draft 2020-12; "
        f"{total_files} vector JSON file(s) parsed; "
        f"{validated_fixtures} fixture(s) schema-validated"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
