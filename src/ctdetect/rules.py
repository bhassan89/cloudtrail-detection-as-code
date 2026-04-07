"""Load Sigma YAML rules and compile them into predicates."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .condition import compile_condition
from .matchers import Predicate, RuleError, compile_selection

LEVELS = ["informational", "low", "medium", "high", "critical"]


@dataclass
class Rule:
    id: str
    title: str
    level: str
    product: str
    service: str
    tags: list[str]
    path: Path
    raw: dict[str, Any]
    match: Predicate = field(repr=False)
    unused_selections: list[str] = field(default_factory=list)

    @property
    def stem(self) -> str:
        return self.path.stem

    @property
    def attack_ids(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if _is_technique(t)]


def _is_technique(tag: str) -> bool:
    return tag.lower().startswith("attack.t") and tag[8:9].isdigit()


def compile_detection(detection: Any) -> tuple[Predicate, list[str]]:
    if not isinstance(detection, dict):
        raise RuleError("detection must be a map")
    if "condition" not in detection:
        raise RuleError("detection has no condition")
    if "timeframe" in detection:
        raise RuleError("timeframe/aggregation is not supported")
    selections = {
        str(name): compile_selection(str(name), body) for name, body in detection.items() if name != "condition"
    }
    cond = detection["condition"]
    conds = cond if isinstance(cond, list) else [cond]
    preds = []
    used: set[str] = set()
    for c in conds:
        p, u = compile_condition(c, selections)
        preds.append(p)
        used |= u
    unused = sorted(set(selections) - used)
    if len(preds) == 1:
        return preds[0], unused
    return (lambda ev: any(p(ev) for p in preds)), unused


def parse_rule(doc: Any, path: Path) -> Rule:
    if not isinstance(doc, dict):
        raise RuleError("rule must be a YAML map")
    logsource = doc.get("logsource") or {}
    if not isinstance(logsource, dict):
        raise RuleError("logsource must be a map")
    match, unused = compile_detection(doc.get("detection"))
    tags = doc.get("tags") or []
    return Rule(
        id=str(doc.get("id", "")),
        title=str(doc.get("title", "")),
        level=str(doc.get("level", "")).lower(),
        product=str(logsource.get("product", "")).lower(),
        service=str(logsource.get("service", "")).lower(),
        tags=[str(t) for t in tags] if isinstance(tags, list) else [],
        path=path,
        raw=doc,
        match=match,
        unused_selections=unused,
    )


def load_rule(path: Path) -> Rule:
    try:
        docs = [d for d in yaml.safe_load_all(path.read_text()) if d is not None]
    except yaml.YAMLError as e:
        raise RuleError(f"{path}: invalid YAML: {e}") from None
    if len(docs) != 1:
        raise RuleError(f"{path}: expected one YAML document, found {len(docs)}")
    try:
        return parse_rule(docs[0], path)
    except RuleError as e:
        raise RuleError(f"{path}: {e}") from None


def rule_files(paths: list[Path] | Path) -> list[Path]:
    if isinstance(paths, Path):
        paths = [paths]
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            out.extend(sorted(q for q in p.rglob("*") if q.suffix in (".yml", ".yaml")))
        else:
            out.append(p)
    return out


def load_rules(paths: list[Path] | Path) -> list[Rule]:
    return [load_rule(p) for p in rule_files(paths)]
