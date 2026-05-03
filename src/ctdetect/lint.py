"""Rule lint: the checks behind `ctdetect validate` and tests/test_lint.py."""

from __future__ import annotations

import datetime as dt
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from .matchers import RuleError
from .rules import LEVELS, Rule, load_rule, rule_files

REQUIRED = [
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "logsource",
    "detection",
    "level",
    "tags",
    "falsepositives",
]
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
SERVICES = {"cloudtrail", "guardduty"}
TACTICS = {
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
}
TECHNIQUE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
FILENAME = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*$")


@dataclass
class Problem:
    path: Path
    message: str

    def __str__(self) -> str:
        return f"{self.path}: {self.message}"


def lint_rule(rule: Rule) -> list[str]:
    raw = rule.raw
    msgs: list[str] = []
    for key in REQUIRED:
        if key not in raw or raw[key] in (None, "", [], {}):
            msgs.append(f"missing required field {key!r}")

    try:
        if str(uuid.UUID(rule.id)) != rule.id.lower():
            msgs.append(f"id {rule.id!r} is not a canonical UUID")
    except ValueError:
        msgs.append(f"id {rule.id!r} is not a UUID")

    if "status" in raw and raw["status"] not in STATUSES:
        msgs.append(f"status {raw['status']!r} not one of {sorted(STATUSES)}")
    if rule.level and rule.level not in LEVELS:
        msgs.append(f"level {rule.level!r} not one of {LEVELS}")

    date = raw.get("date")
    if date is not None and not isinstance(date, dt.date):
        try:
            dt.date.fromisoformat(str(date).replace("/", "-"))
        except ValueError:
            msgs.append(f"date {date!r} is not YYYY-MM-DD")

    if rule.product and rule.product != "aws":
        msgs.append(f"logsource.product is {rule.product!r}, expected 'aws'")
    if rule.service and rule.service not in SERVICES:
        msgs.append(f"logsource.service {rule.service!r} not one of {sorted(SERVICES)}")

    tags = raw.get("tags")
    if tags is not None and not isinstance(tags, list):
        msgs.append("tags must be a list")
    techniques = 0
    for t in rule.tags:
        low = t.lower()
        if not low.startswith("attack."):
            continue
        if TECHNIQUE.match(low):
            techniques += 1
        elif low[len("attack.") :] not in TACTICS:
            msgs.append(f"unknown ATT&CK tag {t!r}")
    if "tags" in raw and techniques == 0:
        msgs.append("tags need at least one ATT&CK technique (attack.tNNNN)")

    fps = raw.get("falsepositives")
    if fps is not None and not isinstance(fps, list):
        msgs.append("falsepositives must be a list")

    for name in rule.unused_selections:
        msgs.append(f"selection {name!r} is never used in the condition")

    if not FILENAME.match(rule.path.stem):
        msgs.append(f"file name {rule.path.name!r} should be lower_snake_case")
    return msgs


def lint_paths(paths: list[Path] | Path) -> tuple[list[Rule], list[Problem]]:
    rules: list[Rule] = []
    problems: list[Problem] = []
    files = rule_files(paths)
    if not files:
        problems.append(Problem(Path(str(paths)), "no rule files found"))
    for f in files:
        try:
            rule = load_rule(f)
        except RuleError as e:
            problems.append(Problem(f, str(e).removeprefix(f"{f}: ")))
            continue
        rules.append(rule)
        problems.extend(Problem(f, m) for m in lint_rule(rule))

    seen_ids: dict[str, Path] = {}
    seen_titles: dict[str, Path] = {}
    for r in rules:
        if r.id in seen_ids:
            problems.append(Problem(r.path, f"duplicate id {r.id} (also in {seen_ids[r.id]})"))
        else:
            seen_ids[r.id] = r.path
        key = r.title.lower()
        if key in seen_titles:
            problems.append(Problem(r.path, f"duplicate title {r.title!r} (also in {seen_titles[key]})"))
        else:
            seen_titles[key] = r.path
    return rules, problems
