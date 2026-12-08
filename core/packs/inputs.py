"""Reading pack inputs safely: bounded JSON/YAML loading and a deterministic, non-escaping directory walk.

Inputs are untrusted files. Nothing here executes them; symlinks are never followed, so a connector
directory cannot point the scanner at ~/.ssh or ~/.aws. YAML aliases are refused, so a small file cannot expand
into millions of nodes.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "__pycache__", ".mypy_cache", ".ruff_cache",
                       ".pytest_cache", ".pac"})
MAX_STRUCTURED_BYTES = 10_000_000
DEFAULT_MAX_BYTES = 1_000_000


class YamlAliasError(yaml.YAMLError):
    """The YAML uses an alias (`*name`). Refused: nested aliases expand exponentially (billion laughs)."""


class _NoAliasSafeLoader(yaml.SafeLoader):
    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            mark = self.peek_event().start_mark
            raise YamlAliasError(f"YAML aliases are not accepted in scanned inputs (line {mark.line + 1})")
        return super().compose_node(parent, index)


def load_structured(path: Path) -> Any:
    """Parse a JSON or YAML file (by extension; JSON for anything else). Oversized files raise ValueError, YAML
    aliases raise YamlAliasError, and nesting deeper than the interpreter allows raises RecursionError."""
    path = Path(path)
    if path.stat().st_size > MAX_STRUCTURED_BYTES:
        raise ValueError(f"{path.name} exceeds {MAX_STRUCTURED_BYTES} bytes")
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yml", ".yaml"}:
        return yaml.load(text, Loader=_NoAliasSafeLoader)  # noqa: S506 - a SafeLoader subclass
    return json.loads(text)


def get_field(record: dict[str, Any], dotted: str) -> Any:
    """Look up `a.b.c` as a flat key first, then as a nested path. Missing -> None."""
    if dotted in record:
        return record[dotted]
    current: Any = record
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def is_env_file(path: Path) -> bool:
    """`.env` and `.env.<name>`: secrets files whose contents are never read."""
    name = path.name.lower()
    return name == ".env" or name.startswith(".env.")


def iter_files(root: Path, include_hidden_and_vendored: bool = False) -> Iterator[Path]:
    """Deterministically walk `root`, never following symlinks. By default vendored/ephemeral directories (SKIP_DIRS)
    are pruned and `.env` files skipped. With `include_hidden_and_vendored` (connector intake, where payloads hide in
    `dist/` and `node_modules/`) only `.git` is pruned and `.env` files are yielded: the caller reports them unread."""
    def wanted(file: Path) -> bool:
        return not file.is_symlink() and (include_hidden_and_vendored or not is_env_file(file))

    if root.is_file():
        if wanted(root):
            yield root
        return
    pruned = {".git"} if include_hidden_and_vendored else SKIP_DIRS
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in pruned and not (Path(dirpath) / d).is_symlink())
        for name in sorted(filenames):
            if wanted(file := Path(dirpath) / name):
                yield file


def read_text_file(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> str | None:
    """File contents, or None for binary / oversized / unreadable files."""
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")
