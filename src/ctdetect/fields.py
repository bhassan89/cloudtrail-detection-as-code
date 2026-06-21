"""Field lookup in nested JSON events.

Sigma field names are dotted paths ("userIdentity.type"). CloudTrail nests
lists inside objects (requestParameters.ipPermissions.items[].ipRanges...),
so a path that walks through a list fans out over every element. A lookup
therefore returns a list of leaf values, possibly empty.
"""

from __future__ import annotations

from typing import Any

MISSING = object()


def _get_key(obj: dict, key: str) -> Any:
    if key in obj:
        return obj[key]
    # GuardDuty findings use "Severity" from the API and "severity" inside
    # EventBridge events; fall back to a case-insensitive match.
    lower = key.lower()
    for k, v in obj.items():
        if isinstance(k, str) and k.lower() == lower:
            return v
    return MISSING


def _split(path: str) -> list[str]:
    # A key that itself contains a dot can be quoted with backslash: a\.b
    parts: list[str] = []
    cur = ""
    escape = False
    for ch in path:
        if escape:
            cur += ch
            escape = False
        elif ch == "\\":
            escape = True
        elif ch == ".":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


def lookup(event: Any, path: str) -> list[Any]:
    """Return every value found at path. Lists are flattened at each step."""
    nodes = [event]
    for key in _split(path):
        nxt: list[Any] = []
        for node in nodes:
            for item in node if isinstance(node, list) else [node]:
                if isinstance(item, dict):
                    v = _get_key(item, key)
                    if v is not MISSING:
                        nxt.append(v)
        nodes = nxt
        if not nodes:
            return []
    out: list[Any] = []
    for node in nodes:
        if isinstance(node, list):
            out.extend(node)
        else:
            out.append(node)
    return out
