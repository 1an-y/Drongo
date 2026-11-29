#!/usr/bin/env python3
"""Static architectural boundary and security invariant checker for Drongo.

Enforces the module layout, strict unidirectional dependency DAG,
stdlib/third-party dependency constraints, pure-function policy rules,
ban on preexec_fn, and AuditSink/StateStore separation.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

EXPECTED_MODULES: frozenset[str] = frozenset(
    {
        "cli",
        "config",
        "integrity",
        "policy",
        "protocol",
        "runtime",
        "transport",
        "process",
        "sandbox",
        "sync",
        "storage",
    }
)

ALLOWED_INTERNAL_DEPS: dict[str, frozenset[str]] = {
    "protocol": frozenset(),
    "storage": frozenset(),
    "policy": frozenset(),
    "process": frozenset({"config", "sandbox"}),
    "sandbox": frozenset({"config"}),
    "transport": frozenset({"protocol"}),
    "config": frozenset({"policy", "storage"}),
    "integrity": frozenset({"config", "policy", "protocol", "storage"}),
    "sync": frozenset({"config", "integrity", "storage"}),
    "runtime": frozenset({"config", "integrity", "policy", "protocol", "storage"}),
    "cli": frozenset(
        {
            "config",
            "integrity",
            "policy",
            "protocol",
            "runtime",
            "transport",
            "process",
            "sync",
            "storage",
        }
    ),
}

ALLOWED_THIRD_PARTY_BY_MODULE: dict[str, frozenset[str]] = {
    "protocol": frozenset(),
    "storage": frozenset(),
    "policy": frozenset(),
    "process": frozenset(),
    "sandbox": frozenset(),
    "transport": frozenset({"httpx"}),
    "runtime": frozenset(),
    "cli": frozenset(),
    "config": frozenset({"yaml"}),
    "integrity": frozenset({"rfc8785"}),
    "sync": frozenset({"tomlkit", "rfc8785"}),
}

GLOBAL_ALLOWED_THIRD_PARTY: frozenset[str] = frozenset({"yaml", "rfc8785", "tomlkit", "httpx"})
EXPECTED_RUNTIME_PACKAGES: frozenset[str] = frozenset({"pyyaml", "rfc8785", "tomlkit", "httpx"})
EXPECTED_DEV_PACKAGES: frozenset[str] = frozenset({"pytest", "pytest-asyncio"})

FORBIDDEN_POLICY_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "os",
        "pathlib",
        "io",
        "shutil",
        "tempfile",
        "subprocess",
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "sqlite3",
        "fcntl",
        "mmap",
        "glob",
        "asyncio",
        "signal",
        "ctypes",
        "selectors",
        "fileinput",
        "linecache",
        "webbrowser",
    }
)

FORBIDDEN_POLICY_CALLS: frozenset[str] = frozenset({"open", "eval", "exec", "__import__"})

TRANSITIVE_FORBIDDEN: dict[str, frozenset[str]] = {
    "policy": frozenset({"storage", "runtime", "transport", "process", "sandbox"}),
    "runtime": frozenset({"transport", "cli", "sync", "sandbox"}),
    "sync": frozenset({"runtime", "transport", "process", "sandbox"}),
    "protocol": EXPECTED_MODULES - {"protocol"},
    "storage": EXPECTED_MODULES - {"storage"},
}


def _normalize_pkg_name(spec: str) -> str:
    base = re.split(r"[<>=!~;\[\s]", spec.strip(), maxsplit=1)[0]
    return base.lower().replace("_", "-")


def _compute_transitive_closure(graph: dict[str, frozenset[str]]) -> dict[str, set[str]]:
    closure: dict[str, set[str]] = {node: set(deps) for node, deps in graph.items()}
    changed = True
    while changed:
        changed = False
        for node, deps in closure.items():
            expanded = set(deps)
            for dep in deps:
                expanded |= closure.get(dep, set())
            if expanded != deps:
                closure[node] = expanded
                changed = True
    return closure


def _verify_matrix_invariants(errors: list[str]) -> None:
    if set(ALLOWED_INTERNAL_DEPS) != EXPECTED_MODULES:
        errors.append("Internal dependency matrix keys do not match EXPECTED_MODULES.")
        return

    # Check DAG acyclicity and transitive forbidden boundaries.
    closure = _compute_transitive_closure(ALLOWED_INTERNAL_DEPS)
    for mod, reachable in closure.items():
        if mod in reachable:
            errors.append(f"Cycle detected in ALLOWED_INTERNAL_DEPS involving '{mod}'.")
        forbidden = TRANSITIVE_FORBIDDEN.get(mod, frozenset())
        overlap = reachable & forbidden
        if overlap:
            errors.append(
                f"Transitive forbidden dependency in matrix for '{mod}': {sorted(overlap)}"
            )


def _check_pyproject(root: Path, errors: list[str]) -> tuple[set[str], set[str]]:
    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        errors.append(f"{pyproject_path}: Missing pyproject.toml.")
        return set(), set()

    with pyproject_path.open("rb") as fh:
        data = tomllib.load(fh)

    project = data.get("project", {})
    raw_deps = project.get("dependencies", [])
    runtime_pkgs = {_normalize_pkg_name(d) for d in raw_deps}

    dep_groups = data.get("dependency-groups", {})
    raw_dev = dep_groups.get("dev", [])
    dev_pkgs = {_normalize_pkg_name(d) for d in raw_dev}

    if runtime_pkgs != EXPECTED_RUNTIME_PACKAGES:
        errors.append(
            f"{pyproject_path}: [project].dependencies must be exactly "
            f"{sorted(EXPECTED_RUNTIME_PACKAGES)}, got {sorted(runtime_pkgs)}"
        )

    if dev_pkgs != EXPECTED_DEV_PACKAGES:
        errors.append(
            f"{pyproject_path}: [dependency-groups].dev must be exactly "
            f"{sorted(EXPECTED_DEV_PACKAGES)}, got {sorted(dev_pkgs)}"
        )

    return runtime_pkgs, dev_pkgs


def _check_layout(src_drongo: Path, errors: list[str]) -> None:
    if not src_drongo.is_dir():
        errors.append(f"{src_drongo}: Missing src/drongo directory.")
        return

    if not (src_drongo / "__init__.py").is_file():
        errors.append(f"{src_drongo}: Missing src/drongo/__init__.py.")

    found_dirs: set[str] = set()
    for entry in sorted(src_drongo.iterdir()):
        if entry.name == "__pycache__":
            continue
        if entry.is_file():
            if entry.name != "__init__.py":
                errors.append(
                    f"{entry}: Stray top-level file under src/drongo/ (only __init__.py allowed)."
                )
        elif entry.is_dir():
            found_dirs.add(entry.name)
            if not (entry / "__init__.py").is_file():
                errors.append(f"{entry}: Subpackage missing __init__.py.")

    if found_dirs != EXPECTED_MODULES:
        missing = sorted(EXPECTED_MODULES - found_dirs)
        extra = sorted(found_dirs - EXPECTED_MODULES)
        errors.append(
            f"{src_drongo}: Module layout mismatch. Missing={missing}, Extra={extra}"
        )


def _package_parts_for_file(src_root: Path, py_file: Path) -> list[str]:
    rel = py_file.relative_to(src_root)
    parts = list(rel.with_suffix("").parts)
    if parts[-1] == "__init__":
        return parts[:-1]
    return parts[:-1]


def _resolve_import_from(
    py_file: Path,
    src_root: Path,
    node: ast.ImportFrom,
    errors: list[str],
) -> list[str]:
    if node.level == 0:
        if node.module:
            return [node.module]
        return []

    pkg_parts = _package_parts_for_file(src_root, py_file)
    up_count = node.level - 1
    if up_count >= len(pkg_parts):
        errors.append(
            f"{py_file}:{node.lineno}: Relative import escapes src/drongo package boundary."
        )
        return []

    base_parts = pkg_parts[: len(pkg_parts) - up_count]
    if node.module:
        return [".".join([*base_parts, *node.module.split(".")])]

    targets: list[str] = []
    for alias in node.names:
        if alias.name == "*":
            targets.append(".".join(base_parts))
        else:
            targets.append(".".join([*base_parts, *alias.name.split(".")]))
    return targets


def _storage_domain(module_path: str) -> str | None:
    """Which side of the audit/state separation a storage module belongs to.

    `audit` is its own domain; `redact` is the shared masking helper both sides use;
    every other storage module belongs to the authoritative `state` side (including
    `sqlite_state`), so a future state-side file cannot silently reach the audit stream.
    """
    parts = module_path.split(".")
    if len(parts) >= 3 and parts[0] == "drongo" and parts[1] == "storage":
        if parts[2] == "audit":
            return "audit"
        if parts[2] != "redact":
            return "state"
    return None


def _storage_file_domain(src_drongo: Path, py_file: Path) -> str | None:
    rel = py_file.relative_to(src_drongo / "storage")
    first = rel.parts[0]
    if first == "__init__.py":
        return None  # the package's re-export surface, it touches both sides
    if first == "audit.py" or first == "audit":
        return "audit"
    if first == "redact.py" or first == "redact":
        return None  # shared by both sides
    return "state"  # state.py, sqlite_state.py and anything state-side added later


def _check_source_files(root: Path, errors: list[str]) -> int:
    src_root = root / "src"
    src_drongo = src_root / "drongo"
    if not src_drongo.is_dir():
        return 0

    stdlib_names = sys.stdlib_module_names | {"__future__"}
    py_files = sorted(src_drongo.rglob("*.py"))
    actual_edges: dict[str, set[str]] = {mod: set() for mod in EXPECTED_MODULES}

    for py_file in py_files:
        rel_to_drongo = py_file.relative_to(src_drongo)
        owner_mod = None if len(rel_to_drongo.parts) == 1 else rel_to_drongo.parts[0]

        source_text = py_file.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source_text, filename=str(py_file))
        except SyntaxError as exc:
            errors.append(f"{py_file}:{exc.lineno}: SyntaxError: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "preexec_fn":
                errors.append(
                    f"{py_file}:{node.lineno}: Forbidden 'preexec_fn' keyword argument."
                )

            if owner_mod == "policy" and isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_POLICY_CALLS:
                    errors.append(
                        f"{py_file}:{node.lineno}: Forbidden call '{node.func.id}()' in policy module."
                    )
                elif (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "builtins"
                    and node.func.attr in FORBIDDEN_POLICY_CALLS
                ):
                    errors.append(
                        f"{py_file}:{node.lineno}: Forbidden call 'builtins.{node.func.attr}()' in policy module."
                    )

            imported_modules: list[tuple[int, str]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.append((node.lineno, alias.name))
            elif isinstance(node, ast.ImportFrom):
                for resolved in _resolve_import_from(py_file, src_root, node, errors):
                    imported_modules.append((node.lineno, resolved))

            for lineno, mod_name in imported_modules:
                parts = mod_name.split(".")
                top = parts[0]

                if top == "drongo":
                    if len(parts) >= 2 and parts[1] in EXPECTED_MODULES:
                        target_mod = parts[1]
                        if owner_mod is None:
                            if target_mod not in EXPECTED_MODULES:
                                errors.append(
                                    f"{py_file}:{lineno}: Unknown internal import '{mod_name}'."
                                )
                        elif target_mod != owner_mod:
                            actual_edges[owner_mod].add(target_mod)
                            allowed = ALLOWED_INTERNAL_DEPS.get(owner_mod, frozenset())
                            if target_mod not in allowed:
                                errors.append(
                                    f"{py_file}:{lineno}: Forbidden internal import "
                                    f"'{owner_mod}' -> '{target_mod}' ({mod_name})."
                                )
                        elif owner_mod == "storage":
                            src_domain = _storage_file_domain(src_drongo, py_file)
                            dst_domain = _storage_domain(mod_name)
                            if (
                                src_domain is not None
                                and dst_domain is not None
                                and src_domain != dst_domain
                            ):
                                errors.append(
                                    f"{py_file}:{lineno}: AuditSink and StateStore must remain "
                                    f"strictly separated ({src_domain} -> {dst_domain})."
                                )
                    elif len(parts) >= 2:
                        errors.append(
                            f"{py_file}:{lineno}: Import from unknown drongo module '{mod_name}'."
                        )
                elif top in stdlib_names:
                    if owner_mod == "policy" and top in FORBIDDEN_POLICY_STDLIB_MODULES:
                        errors.append(
                            f"{py_file}:{lineno}: Forbidden I/O/OS stdlib import '{mod_name}' in policy module."
                        )
                else:
                    if top not in GLOBAL_ALLOWED_THIRD_PARTY:
                        errors.append(
                            f"{py_file}:{lineno}: Disallowed third-party import '{mod_name}'."
                        )
                    elif owner_mod is not None:
                        allowed_tp = ALLOWED_THIRD_PARTY_BY_MODULE.get(owner_mod, frozenset())
                        if top not in allowed_tp:
                            errors.append(
                                f"{py_file}:{lineno}: Third-party import '{mod_name}' not permitted "
                                f"in module '{owner_mod}'."
                            )
                    else:
                        errors.append(
                            f"{py_file}:{lineno}: Third-party import '{mod_name}' not permitted in drongo.__init__."
                        )

    # Verify transitive boundaries on actual observed internal edges as well.
    actual_closure = _compute_transitive_closure(
        {mod: frozenset(deps) for mod, deps in actual_edges.items()}
    )
    for mod, reachable in actual_closure.items():
        if mod in reachable:
            errors.append(f"Cycle detected in actual imports involving '{mod}'.")
        forbidden = TRANSITIVE_FORBIDDEN.get(mod, frozenset())
        overlap = reachable & forbidden
        if overlap:
            errors.append(
                f"Actual transitive forbidden dependency from '{mod}': {sorted(overlap)}"
            )

    return len(py_files)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors: list[str] = []

    _verify_matrix_invariants(errors)
    runtime_pkgs, dev_pkgs = _check_pyproject(root, errors)
    _check_layout(root / "src" / "drongo", errors)
    scanned_files = _check_source_files(root, errors)

    if errors:
        print("Dependency and boundary verification FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print("Dependency and boundary verification PASSED:")
    print(f"  - Modules verified: {len(EXPECTED_MODULES)} ({', '.join(sorted(EXPECTED_MODULES))})")
    print(f"  - Python files scanned: {scanned_files}")
    print(f"  - Runtime dependencies: {sorted(runtime_pkgs)}")
    print(f"  - Dev dependencies: {sorted(dev_pkgs)}")
    print("  - Unidirectional DAG & transitive isolation: OK")
    print("  - Policy pure-function / zero-I/O check: OK")
    print("  - preexec_fn ban check: OK")
    print("  - AuditSink / StateStore separation check: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
