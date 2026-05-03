from pathlib import Path

import pytest

from ctdetect.lint import lint_paths, lint_rule
from ctdetect.rules import LEVELS, load_rule, parse_rule, rule_files

ROOT = Path(__file__).resolve().parent.parent
RULE_PATHS = rule_files(ROOT / "rules")


@pytest.mark.parametrize("path", RULE_PATHS, ids=[p.stem for p in RULE_PATHS])
def test_rule_is_clean(path):
    rule = load_rule(path)
    assert lint_rule(rule) == []
    assert rule.level in LEVELS
    assert rule.attack_ids, "needs at least one ATT&CK technique tag"


def test_ids_and_titles_unique():
    rules, problems = lint_paths(ROOT / "rules")
    assert problems == []
    assert len({r.id for r in rules}) == len(rules)
    assert len({r.title for r in rules}) == len(rules)


def test_rule_dir_matches_service():
    for path in RULE_PATHS:
        assert load_rule(path).service == path.parent.name, path


GOOD = {
    "title": "t",
    "id": "0b7a3f2e-5d1c-4c8e-9a6b-2f4e8d1c3a5b",
    "status": "test",
    "description": "d",
    "author": "a",
    "date": "2026-04-01",
    "logsource": {"product": "aws", "service": "cloudtrail"},
    "detection": {"selection": {"eventName": "X"}, "condition": "selection"},
    "level": "high",
    "tags": ["attack.t1562.008"],
    "falsepositives": ["none"],
}


def _lint(**changes):
    doc = {**GOOD, **changes}
    for k, v in list(doc.items()):
        if v is None:
            del doc[k]
    return lint_rule(parse_rule(doc, Path("rules/cloudtrail/example_rule.yml")))


def test_good_rule_passes():
    assert _lint() == []


@pytest.mark.parametrize(
    "changes, expect",
    [
        ({"title": None}, "missing required field 'title'"),
        ({"falsepositives": None}, "missing required field 'falsepositives'"),
        ({"id": "not-a-uuid"}, "is not a UUID"),
        ({"level": "severe"}, "level 'severe'"),
        ({"status": "done"}, "status 'done'"),
        ({"date": "April 1st"}, "is not YYYY-MM-DD"),
        ({"tags": ["attack.defense_evasion"]}, "at least one ATT&CK technique"),
        ({"tags": ["attack.t1562", "attack.sneaky"]}, "unknown ATT&CK tag"),
        ({"logsource": {"product": "gcp", "service": "audit"}}, "expected 'aws'"),
        ({"logsource": {"product": "aws", "service": "vpcflow"}}, "logsource.service 'vpcflow'"),
        (
            {"detection": {"selection": {"eventName": "X"}, "filter": {"errorCode": "Y"}, "condition": "selection"}},
            "selection 'filter' is never used",
        ),
    ],
)
def test_lint_catches(changes, expect):
    msgs = _lint(**changes)
    assert any(expect in m for m in msgs), msgs


def test_duplicate_ids(tmp_path):
    src = (ROOT / "rules" / "cloudtrail" / "root_console_login.yml").read_text()
    (tmp_path / "a.yml").write_text(src)
    (tmp_path / "b.yml").write_text(src.replace("Root User Console Login", "Another Title"))
    _, problems = lint_paths(tmp_path)
    assert any("duplicate id" in p.message for p in problems)


def test_broken_rule_reported_not_raised(tmp_path):
    (tmp_path / "bad.yml").write_text("title: x\ndetection:\n  sel:\n    a|nope: 1\n  condition: sel\n")
    rules, problems = lint_paths(tmp_path)
    assert rules == []
    assert "unsupported modifier |nope" in problems[0].message


def test_empty_dir(tmp_path):
    _, problems = lint_paths(tmp_path)
    assert problems and "no rule files" in problems[0].message
