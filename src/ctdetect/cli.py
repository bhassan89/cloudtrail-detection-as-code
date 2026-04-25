"""ctdetect command line.

    ctdetect scan FILE... [--rules DIR] [--format table|json] [-o FILE]

Exit codes: 0 clean, 1 any match, 2 usage or input errors.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import scan
from .events import InputError, load_paths
from .matchers import RuleError
from .output import as_json, table
from .rules import load_rules


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ctdetect", description="Sigma detections for CloudTrail and GuardDuty logs")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run rules over log files")
    s.add_argument("inputs", nargs="+", type=Path, help="CloudTrail/GuardDuty JSON, JSONL or .gz files, or directories")
    s.add_argument("--rules", type=Path, action="append", help="rule file or directory (default: rules/)")
    s.add_argument("--format", choices=["table", "json"], default="table")
    s.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    return p


def _scan(args: argparse.Namespace) -> int:
    rule_paths = args.rules or [Path("rules")]
    try:
        rules = load_rules(rule_paths)
    except (RuleError, OSError) as e:
        print(f"ctdetect: {e}", file=sys.stderr)
        return 2
    if not rules:
        print(f"ctdetect: no rules found in {', '.join(map(str, rule_paths))}", file=sys.stderr)
        return 2
    try:
        events = load_paths(args.inputs)
    except (InputError, OSError) as e:
        print(f"ctdetect: {e}", file=sys.stderr)
        return 2

    matches = scan(rules, events)
    report = as_json(matches) if args.format == "json" else table(matches)
    if args.output:
        args.output.write_text(report)
    else:
        sys.stdout.write(report)
    print(f"{len(events)} events, {len(rules)} rules, {len(matches)} matches", file=sys.stderr)
    return 1 if matches else 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    return _scan(args)


if __name__ == "__main__":
    sys.exit(main())
