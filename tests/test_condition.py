import pytest

from ctdetect.condition import compile_condition, tokenize
from ctdetect.matchers import RuleError

T = lambda ev: True  # noqa: E731
F = lambda ev: False  # noqa: E731


def run(cond, **sels):
    pred, used = compile_condition(cond, sels)
    return pred({}), used


def test_tokenize():
    assert tokenize("sel and not (filter_a or 1 of f*)") == [
        "sel",
        "and",
        "not",
        "(",
        "filter_a",
        "or",
        "1",
        "of",
        "f*",
        ")",
    ]


@pytest.mark.parametrize(
    "cond, want",
    [
        ("a", True),
        ("b", False),
        ("a and b", False),
        ("a or b", True),
        ("not b", True),
        ("a and not b", True),
        ("not a or b", False),
        ("b or a and b", False),  # and binds tighter than or
        ("(b or a) and a", True),
        ("not (a and b)", True),
        ("A AND NOT B", None),  # selection names are case sensitive
    ],
)
def test_boolean(cond, want):
    sels = {"a": T, "b": F}
    if want is None:
        with pytest.raises(RuleError, match="unknown selection"):
            run(cond, **sels)
        return
    assert run(cond, **sels)[0] is want


def test_keywords_case_insensitive():
    assert run("a AND NOT b", a=T, b=F)[0] is True


def test_one_of_pattern():
    ok, used = run("1 of sel_*", sel_x=F, sel_y=T, other=F)
    assert ok is True
    assert used == {"sel_x", "sel_y"}


def test_all_of_pattern():
    assert run("all of sel_*", sel_x=T, sel_y=F)[0] is False
    assert run("all of sel_*", sel_x=T, sel_y=T)[0] is True


def test_them():
    assert run("1 of them", a=F, b=T)[0] is True
    assert run("all of them", a=F, b=T)[0] is False


def test_not_one_of_filters():
    assert run("sel and not 1 of filter_*", sel=T, filter_a=F, filter_b=F)[0] is True
    assert run("sel and not 1 of filter_*", sel=T, filter_a=F, filter_b=T)[0] is False


@pytest.mark.parametrize(
    "cond, err",
    [
        ("", "non-empty"),
        ("a and", "ends early"),
        ("(a or b", "ends early"),
        ("a b", "unexpected 'b'"),
        ("a | count() > 5", "aggregations"),
        ("1 of nothing_*", "matches no selection"),
        ("and a", "unexpected 'and'"),
    ],
)
def test_errors(cond, err):
    with pytest.raises(RuleError, match=err):
        run(cond, a=T, b=F)
