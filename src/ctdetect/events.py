"""Read CloudTrail records and GuardDuty findings from files.

Accepted shapes, in .json, .jsonl/.ndjson, and gzip of either:

- CloudTrail S3 delivery: {"Records": [ ... ]}
- `aws cloudtrail lookup-events`: {"Events": [{"CloudTrailEvent": "<json string>"}]}
- `aws guardduty get-findings`: {"Findings": [ ... ]}
- EventBridge events: {"detail-type": "AWS API Call via CloudTrail" | "GuardDuty Finding", "detail": {...}}
- a bare list of any of the above, or a single record
- JSONL where each line is any of the above
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CLOUDTRAIL = "cloudtrail"
GUARDDUTY = "guardduty"


class InputError(ValueError):
    pass


@dataclass
class Event:
    source: str  # cloudtrail or guardduty
    data: dict[str, Any]
    origin: str  # file:index, for reporting


def classify(obj: dict) -> str | None:
    if "eventName" in obj and ("eventSource" in obj or "eventVersion" in obj):
        return CLOUDTRAIL
    keys = {k.lower() for k in obj}
    if {"type", "severity"} <= keys and ("schemaversion" in keys or "resource" in keys):
        return GUARDDUTY
    return None


def _unwrap(obj: Any) -> Iterator[tuple[str, dict]]:
    if isinstance(obj, list):
        for item in obj:
            yield from _unwrap(item)
        return
    if not isinstance(obj, dict):
        return
    if isinstance(obj.get("Records"), list):
        yield from _unwrap(obj["Records"])
        return
    if isinstance(obj.get("Findings"), list):
        yield from _unwrap(obj["Findings"])
        return
    if isinstance(obj.get("Events"), list):
        for e in obj["Events"]:
            raw = e.get("CloudTrailEvent") if isinstance(e, dict) else None
            if isinstance(raw, str):
                try:
                    yield from _unwrap(json.loads(raw))
                except json.JSONDecodeError:
                    continue
        return
    if "detail-type" in obj and isinstance(obj.get("detail"), dict):
        yield from _unwrap(obj["detail"])
        return
    kind = classify(obj)
    if kind:
        yield kind, obj


def _open_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InputError(f"{path}: not utf-8: {e}") from None


def _is_jsonl(path: Path) -> bool:
    name = path.name.lower().removesuffix(".gz")
    return name.endswith(".jsonl") or name.endswith(".ndjson")


def parse_text(text: str, name: str, jsonl: bool = False) -> list[Event]:
    events: list[Event] = []
    if jsonl:
        docs = []
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                docs.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise InputError(f"{name}:{lineno}: {e.msg}") from None
    else:
        try:
            docs = [json.loads(text)]
        except json.JSONDecodeError as e:
            raise InputError(f"{name}: {e.msg} at line {e.lineno}") from None
    for doc in docs:
        for kind, data in _unwrap(doc):
            events.append(Event(kind, data, f"{name}#{len(events)}"))
    return events


def load_file(path: Path) -> list[Event]:
    return parse_text(_open_text(path), str(path), jsonl=_is_jsonl(path))


def load_paths(paths: list[Path]) -> list[Event]:
    out: list[Event] = []
    for p in paths:
        if p.is_dir():
            files = sorted(
                q
                for q in p.rglob("*")
                if q.is_file() and q.name.lower().removesuffix(".gz").endswith((".json", ".jsonl", ".ndjson"))
            )
        else:
            files = [p]
        for f in files:
            out.extend(load_file(f))
    return out
