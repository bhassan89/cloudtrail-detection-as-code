"""Parser for the Sigma condition expression.

Grammar (lowest to highest precedence):

    expr    := term ("or" term)*
    term    := factor ("and" factor)*
    factor  := "not" factor | "(" expr ")" | quant | NAME
    quant   := ("1" | "all") "of" (PATTERN | "them")

PATTERN is a selection name with an optional trailing "*" (selection_*).
Pipes ("| count() > 5") are aggregation and are rejected.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable

from .matchers import Predicate, RuleError

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*\-]+|\S)")


def tokenize(text: str) -> list[str]:
    tokens = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            break
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], selections: dict[str, Predicate]):
        self.tokens = tokens
        self.pos = 0
        self.selections = selections
        self.used: set[str] = set()

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise RuleError("condition ends early")
        self.pos += 1
        return tok

    def expect(self, want: str) -> None:
        tok = self.take()
        if tok.lower() != want:
            raise RuleError(f"condition: expected {want!r}, got {tok!r}")

    def parse(self) -> Predicate:
        node = self.expr()
        if self.peek() is not None:
            tok = self.peek()
            if tok == "|":
                raise RuleError("condition: aggregations (| count() ...) are not supported")
            raise RuleError(f"condition: unexpected {tok!r}")
        return node

    def expr(self) -> Predicate:
        left = self.term()
        while (self.peek() or "").lower() == "or":
            self.take()
            right = self.term()
            left = _or(left, right)
        return left

    def term(self) -> Predicate:
        left = self.factor()
        while (self.peek() or "").lower() == "and":
            self.take()
            right = self.factor()
            left = _and(left, right)
        return left

    def factor(self) -> Predicate:
        tok = self.take()
        low = tok.lower()
        if low == "not":
            inner = self.factor()
            return lambda ev: not inner(ev)
        if tok == "(":
            inner = self.expr()
            self.expect(")")
            return inner
        if low in ("1", "all", "any") and (self.peek() or "").lower() == "of":
            self.take()
            return self.quantifier(low)
        if tok in self.selections:
            self.used.add(tok)
            return self.selections[tok]
        if tok in ("and", "or", ")", "|"):
            raise RuleError(f"condition: unexpected {tok!r}")
        raise RuleError(f"condition references unknown selection {tok!r}")

    def quantifier(self, how: str) -> Predicate:
        target = self.take()
        if target.lower() == "them":
            names = [n for n in self.selections if not n.startswith("_")]
        else:
            names = [n for n in self.selections if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise RuleError(f"condition: {how} of {target} matches no selection")
        self.used.update(names)
        preds = [self.selections[n] for n in sorted(names)]
        combine: Callable = all if how == "all" else any
        return lambda ev: combine(p(ev) for p in preds)


def _and(a: Predicate, b: Predicate) -> Predicate:
    return lambda ev: a(ev) and b(ev)


def _or(a: Predicate, b: Predicate) -> Predicate:
    return lambda ev: a(ev) or b(ev)


def compile_condition(text: str, selections: dict[str, Predicate]) -> tuple[Predicate, set[str]]:
    """Return the compiled condition and the set of selection names it uses."""
    if not isinstance(text, str) or not text.strip():
        raise RuleError("condition must be a non-empty string")
    p = _Parser(tokenize(text), selections)
    pred = p.parse()
    return pred, p.used
