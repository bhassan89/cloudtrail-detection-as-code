"""Every rule must fire on every event in its attack fixture and on none of
the events in its benign fixture. Rules are discovered from rules/, so a new
rule without fixtures fails here."""

from pathlib import Path

import pytest

from ctdetect.engine import applies
from ctdetect.events import load_file
from ctdetect.rules import load_rule, rule_files

ROOT = Path(__file__).resolve().parent.parent
RULE_PATHS = rule_files(ROOT / "rules")
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _fixture(stem: str, kind: str) -> Path:
    found = sorted((FIXTURES / stem).glob(f"{kind}.json*"))
    if not found:
        pytest.fail(f"rule {stem} has no tests/fixtures/{stem}/{kind}.json or .jsonl")
    return found[0]


def _ids(paths):
    return [p.stem for p in paths]


def test_rules_discovered():
    assert RULE_PATHS, "no rules found under rules/"


@pytest.mark.parametrize("path", RULE_PATHS, ids=_ids(RULE_PATHS))
def test_attack_fixture_fires(path):
    rule = load_rule(path)
    events = load_file(_fixture(rule.stem, "attack"))
    assert events, "attack fixture is empty"
    missed = [ev.origin for ev in events if not (applies(rule, ev) and rule.match(ev.data))]
    assert not missed, f"{rule.stem} did not fire on {missed}"


@pytest.mark.parametrize("path", RULE_PATHS, ids=_ids(RULE_PATHS))
def test_benign_fixture_is_quiet(path):
    rule = load_rule(path)
    events = load_file(_fixture(rule.stem, "benign"))
    assert events, "benign fixture is empty"
    hits = [ev.origin for ev in events if applies(rule, ev) and rule.match(ev.data)]
    assert not hits, f"{rule.stem} fired on benign events {hits}"


def test_no_orphan_fixtures():
    stems = {p.stem for p in RULE_PATHS}
    orphans = sorted(d.name for d in FIXTURES.iterdir() if d.is_dir() and d.name not in stems)
    assert not orphans, f"fixture directories without a rule: {orphans}"
