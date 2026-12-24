"""Run the imports of a cell's test script, before any guest boots.

``script_imports.py SCRIPT``: a distribution's driver runs its script unchecked,
so a helper that is no longer there fails only on the runner, after the queue.
This runs the script's ``import`` lines and its ``sys.path`` changes, and looks
up every attribute the script takes from a module. The driver's build runs it
(distro.nix), so a cell whose script cannot start does not build.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import ModuleType


def missing(script: str) -> list[str]:
    """What ``script`` imports, or takes from a module, that is not there."""
    names: dict[str, object] = {}
    problems = []
    tree = ast.parse(script)
    for node in tree.body:
        path = isinstance(node, ast.Expr) and ast.unparse(node).startswith("sys.path.")
        if path or isinstance(node, ast.Import | ast.ImportFrom):
            code = compile(ast.Module([node], []), "script", "exec")
            try:
                exec(code, names)  # noqa: S102
            except ImportError as error:
                problems.append(f"line {node.lineno}: {error}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = names.get(node.value.id)
            if isinstance(module, ModuleType) and not hasattr(module, node.attr):
                problems.append(f"line {node.lineno}: no {node.value.id}.{node.attr}")
    return problems


if __name__ == "__main__":
    found = missing(Path(sys.argv[1]).read_text(encoding="utf-8"))
    sys.exit("\n".join(found) if found else 0)
