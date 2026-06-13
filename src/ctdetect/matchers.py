"""Compile one Sigma field spec ("field|mod|mod": value) into a predicate."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any

from .fields import lookup

Predicate = Callable[[dict], bool]

STRING_MODIFIERS = {"contains", "startswith", "endswith", "re"}
NUMERIC_MODIFIERS = {"gt", "gte", "lt", "lte"}
OTHER_MODIFIERS = {"all", "exists", "fieldref", "cidr"}
MODIFIERS = STRING_MODIFIERS | NUMERIC_MODIFIERS | OTHER_MODIFIERS


class RuleError(ValueError):
    """A rule uses something the engine does not understand."""


def _scalar(v: Any) -> bool:
    return v is None or isinstance(v, (str, int, float, bool))


def _text(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _number(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v)
        except ValueError:
            return None
    return None


def _wildcard_regex(pattern: str) -> re.Pattern:
    """Sigma plain values: * and ? are wildcards, backslash escapes them."""
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _value_test(modifiers: list[str], expected: Any) -> Callable[[Any], bool]:
    """Test for a single expected value against a single event value."""
    kind = next((m for m in modifiers if m in STRING_MODIFIERS | NUMERIC_MODIFIERS | {"cidr"}), None)

    if expected is None:
        return lambda v: v is None

    if kind in NUMERIC_MODIFIERS:
        limit = _number(expected)
        if limit is None:
            raise RuleError(f"|{kind} needs a number, got {expected!r}")
        ops = {
            "gt": lambda a: a > limit,
            "gte": lambda a: a >= limit,
            "lt": lambda a: a < limit,
            "lte": lambda a: a <= limit,
        }
        op = ops[kind]

        def numeric(v: Any) -> bool:
            n = _number(v)
            return n is not None and op(n)

        return numeric

    if kind == "cidr":
        try:
            net = ipaddress.ip_network(str(expected), strict=False)
        except ValueError as e:
            raise RuleError(f"bad cidr {expected!r}: {e}") from None

        def in_net(v: Any) -> bool:
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False

        return in_net

    if kind == "re":
        try:
            rx = re.compile(str(expected))
        except re.error as e:
            raise RuleError(f"bad regex {expected!r}: {e}") from None
        return lambda v: v is not None and rx.search(_text(v)) is not None

    want = _text(expected)
    if kind == "contains":
        low = want.lower()
        return lambda v: v is not None and low in _text(v).lower()
    if kind == "startswith":
        low = want.lower()
        return lambda v: v is not None and _text(v).lower().startswith(low)
    if kind == "endswith":
        low = want.lower()
        return lambda v: v is not None and _text(v).lower().endswith(low)

    # Plain equality, case-insensitive, with wildcards for strings.
    exp_num = _number(expected) if not isinstance(expected, str) else None
    if isinstance(expected, str) and ("*" in expected or "?" in expected):
        rx = _wildcard_regex(expected)
        return lambda v: v is not None and rx.fullmatch(_text(v)) is not None
    low = want.lower()

    def equals(v: Any) -> bool:
        if v is None:
            return False
        if exp_num is not None:
            n = _number(v)
            if n is not None:
                return n == exp_num
        return _text(v).lower() == low

    return equals


def compile_field(spec: str, value: Any) -> Predicate:
    """Build a predicate for one "field|modifiers: value" entry."""
    field, *modifiers = spec.split("|")
    if not field:
        raise RuleError(f"empty field name in {spec!r}")
    for m in modifiers:
        if m not in MODIFIERS:
            raise RuleError(f"unsupported modifier |{m} on {field}")
    kinds = [m for m in modifiers if m in STRING_MODIFIERS | NUMERIC_MODIFIERS | {"cidr"}]
    if len(kinds) > 1:
        raise RuleError(f"{spec}: only one of {sorted(kinds)} allowed")

    if "exists" in modifiers:
        if not isinstance(value, bool):
            raise RuleError(f"{spec}: |exists takes true or false")
        want = value
        return lambda ev: (len([v for v in lookup(ev, field) if v is not None]) > 0) == want

    if "fieldref" in modifiers:
        others = value if isinstance(value, list) else [value]
        if not all(isinstance(o, str) for o in others):
            raise RuleError(f"{spec}: |fieldref takes field names")

        def fieldref(ev: dict) -> bool:
            mine = {_text(v).lower() for v in lookup(ev, field) if _scalar(v) and v is not None}
            for other in others:
                theirs = {_text(v).lower() for v in lookup(ev, other) if _scalar(v) and v is not None}
                if mine & theirs:
                    return True
            return False

        return fieldref

    expected = value if isinstance(value, list) else [value]
    if not expected:
        raise RuleError(f"{spec}: empty value list")
    for e in expected:
        if not _scalar(e):
            raise RuleError(f"{spec}: values must be scalars, got {type(e).__name__}")
    tests = [_value_test(modifiers, e) for e in expected]
    match_all = "all" in modifiers

    def pred(ev: dict) -> bool:
        found = [v for v in lookup(ev, field) if _scalar(v)]
        if not found:
            # "field: null" matches a missing field too.
            found = [None]

        def one(t: Callable[[Any], bool]) -> bool:
            return any(t(v) for v in found)

        if match_all:
            return all(one(t) for t in tests)
        return any(one(t) for t in tests)

    return pred


def compile_selection(name: str, body: Any) -> Predicate:
    """A selection is a map (AND of fields) or a list of maps (OR)."""
    if isinstance(body, dict):
        if not body:
            raise RuleError(f"selection {name} is empty")
        preds = [compile_field(str(k), v) for k, v in body.items()]
        return lambda ev: all(p(ev) for p in preds)
    if isinstance(body, list):
        if not body or not all(isinstance(b, dict) for b in body):
            raise RuleError(f"selection {name}: lists must contain maps (keyword search is not supported)")
        alts = [compile_selection(name, b) for b in body]
        return lambda ev: any(a(ev) for a in alts)
    raise RuleError(f"selection {name} must be a map or a list of maps")
