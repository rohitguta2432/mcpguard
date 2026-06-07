"""MCPGuard manifest loader.

Accepts:
  - A path to a single JSON file (MCP manifest or tool-list).
  - A directory path — scans recursively for *.json files.

Expected format (either top-level tools array or a manifest with tools key):

    {"tools": [{"name": "...", "description": "...", "inputSchema": {...}}]}

Also accepts a bare list of tool objects at the top level.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_file(path: Path) -> dict[str, Any]:
    """Parse one JSON file into a normalised manifest dict with a 'tools' list."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc

    if isinstance(raw, list):
        return {"tools": raw, "_source": str(path)}
    if isinstance(raw, dict):
        if "tools" not in raw:
            # Treat the dict itself as a single-tool entry if it has a 'name' key
            if "name" in raw:
                return {"tools": [raw], "_source": str(path)}
            return {"tools": [], "_source": str(path)}
        raw["_source"] = str(path)
        return raw
    raise ValueError(f"Unexpected top-level JSON type in {path}: {type(raw).__name__}")


def load_dir(directory: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Return a list of (path, manifest) for every *.json file under directory."""
    results = []
    for p in sorted(directory.rglob("*.json")):
        try:
            results.append((p, load_file(p)))
        except ValueError as exc:
            # Skip unparseable files with a warning
            import sys
            print(f"[warn] skipping {p}: {exc}", file=sys.stderr)
    return results
