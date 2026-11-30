"""Static agreement between pinned Android package producers and their consumers."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable
from pathlib import Path


def _resolve_literal(node: ast.expr, constants: dict) -> object:
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    if isinstance(node, ast.Constant):
        return node.value
    return None


def _apk_manifest_schemas(source: bytes, *, package_schema: str | None = None) -> set[str]:
    tree = ast.parse(source)
    constants = {
        node.targets[0].id: node.value.value for node in tree.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }
    if package_schema is not None and any(
        isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == "android_apk"
        and any(alias.name == "APK_PACKAGE_SCHEMA" and alias.asname is None for alias in node.names)
        for node in tree.body
    ):
        constants.setdefault("APK_PACKAGE_SCHEMA", package_schema)
    return {
        schema for node in ast.walk(tree) if isinstance(node, ast.Dict)
        for key, value in zip(node.keys, node.values, strict=True)
        if isinstance(key, ast.Constant) and key.value == "schema"
        if isinstance(schema := _resolve_literal(value, constants), str)
        and schema.startswith("emulebb.android.apk-package/")
    }


def _harness_schema(source: bytes) -> str:
    tree = ast.parse(source)
    schemas = {
        node.value for function in tree.body
        if isinstance(function, ast.FunctionDef) and function.name in {"admit_payload", "_admit_payload"}
        for node in ast.walk(function)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and node.value.startswith("emulebb.android.apk-package/")
    }
    if len(schemas) != 1:
        raise RuntimeError("Cannot identify one signed APK schema in the pinned Harness admission code")
    return schemas.pop()


def check_apk_manifest_contract(*, producer_sha: str, harness_sha: str, validator_sha: str,
                                read: Callable[[str, str, str], bytes]) -> str:
    """Check all three exact revisions before producing an APK or starting an emulator."""
    builder = "emulebb-build"
    package = "emule_workspace/android_apk.py"
    schemas = _apk_manifest_schemas(read(builder, producer_sha, package))
    schema = _harness_schema(read("emulebb-build-tests", harness_sha, "emule_test_harness/android_apk_lifecycle.py"))
    validator_producer = _apk_manifest_schemas(read(builder, validator_sha, package))
    validator_schemas = _apk_manifest_schemas(
        read(builder, validator_sha, "emule_workspace/android_apk_candidate.py"),
        package_schema=next(iter(validator_producer)) if len(validator_producer) == 1 else None,
    )
    failures = []
    if schemas != {schema}:
        failures.append(f"APK Builder {producer_sha} declares {sorted(schemas)}; Harness {harness_sha} admits {schema}")
    if validator_schemas != schemas:
        failures.append(f"APK release validator {validator_sha} admits {sorted(validator_schemas)}; "
                        f"Builder {producer_sha} emits {sorted(schemas)}")
    if failures:
        raise RuntimeError("\n".join(failures))
    return schema


def check_shell_manifest_contract(producer_source: bytes) -> str:
    """Require that the validator's release inventory consumes the producer's manifest schema."""
    from .android_package import TARGETS, names
    from .release import release_asset_manifest_schemas

    tree = ast.parse(producer_source)
    constants = {
        node.targets[0].id: node.value.value for node in tree.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }
    schemas = {
        schema for function in tree.body
        if isinstance(function, ast.FunctionDef) and function.name == "write_bundle"
        for node in ast.walk(function) if isinstance(node, ast.Dict)
        for key, value in zip(node.keys, node.values, strict=True)
        if isinstance(key, ast.Constant) and key.value == "schema"
        if isinstance(schema := _resolve_literal(value, constants), str)
        and schema.startswith("emulebb.android.native-package/")
    }
    if len(schemas) != 1:
        raise RuntimeError("Cannot identify one Android shell manifest schema emitted by the pinned producer")
    emitted = schemas.pop()
    version = "0.1.0-beta.1.nightly.20000101.g11111111"
    expected = release_asset_manifest_schemas(version, "full")
    for abi in TARGETS:
        asset = names(version, abi)["archive"]
        if expected.get(asset) != emitted:
            raise RuntimeError(f"Android shell {abi} producer emits {emitted}; assembly requires {expected.get(asset)}")
    return emitted


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shell-producer", required=True, type=Path,
                        help="The source file from the exact Android shell producer revision")
    args = parser.parse_args()
    print(check_shell_manifest_contract(args.shell_producer.read_bytes()))


if __name__ == "__main__":
    main()
