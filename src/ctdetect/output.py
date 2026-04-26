"""Render matches as a table or JSON."""

from __future__ import annotations

import json

from .engine import Match
from .rules import LEVELS


def _order(m: Match) -> tuple:
    return (-LEVELS.index(m.rule.level), m.summary["time"], m.rule.stem)


def table(matches: list[Match]) -> str:
    if not matches:
        return "no matches\n"
    rows = [("LEVEL", "RULE", "TIME", "ACCOUNT", "ACTOR", "EVENT", "SOURCE")]
    for m in sorted(matches, key=_order):
        s = m.summary
        rows.append(
            (m.rule.level.upper(), m.rule.stem, s["time"], s["account"], s["actor"], s["event"], s["source_ip"])
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in rows]
    return "\n".join(lines) + "\n"


def as_json(matches: list[Match]) -> str:
    out = []
    for m in sorted(matches, key=_order):
        out.append(
            {
                "rule": {
                    "id": m.rule.id,
                    "name": m.rule.stem,
                    "title": m.rule.title,
                    "level": m.rule.level,
                    "attack": m.rule.attack_ids,
                },
                "origin": m.event.origin,
                "log": m.event.source,
                **m.summary,
                "event_id": str(m.event.data.get("eventID") or m.event.data.get("id") or m.event.data.get("Id") or ""),
            }
        )
    return json.dumps(out, indent=2) + "\n"
