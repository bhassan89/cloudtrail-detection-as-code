import pytest

from ctdetect.matchers import RuleError, compile_field, compile_selection

EV = {
    "eventName": "PutBucketPolicy",
    "eventSource": "s3.amazonaws.com",
    "sourceIPAddress": "185.220.101.4",
    "userIdentity": {"type": "IAMUser", "userName": "alice"},
    "requestParameters": {"userName": "Alice", "enable": False, "ports": [22, 3389]},
    "errorCode": None,
    "Severity": 7.5,
}


@pytest.mark.parametrize(
    "spec, value, want",
    [
        ("eventName", "PutBucketPolicy", True),
        ("eventName", "putbucketpolicy", True),
        ("eventName", "PutBucketAcl", False),
        ("eventName", ["DeleteBucket", "PutBucketPolicy"], True),
        ("eventName", "Put*Policy", True),
        ("eventName", "Put?ucketPolicy", True),
        ("eventName", "Put*Acl", False),
        ("eventName|contains", "Bucket", True),
        ("eventName|startswith", "put", True),
        ("eventName|endswith", "Acl", False),
        ("eventName|re", "^Put(Bucket)?Policy$", True),
        ("eventName|re", "^putbucketpolicy$", False),
        ("eventName|contains|all", ["Put", "Policy"], True),
        ("eventName|contains|all", ["Put", "Acl"], False),
        ("requestParameters.enable", False, True),
        ("requestParameters.enable", True, False),
        ("requestParameters.ports", 3389, True),
        ("requestParameters.ports", "22", True),
        ("requestParameters.ports", 80, False),
        ("Severity|gte", 7, True),
        ("Severity|gt", 7.5, False),
        ("Severity|lt", 9, True),
        ("Severity|lte", 2, False),
        ("sourceIPAddress|cidr", "185.220.100.0/22", True),
        ("sourceIPAddress|cidr", "10.0.0.0/8", False),
        ("userIdentity.arn", None, True),
        ("errorCode", None, True),
        ("userIdentity.type", None, False),
        ("errorCode|exists", True, False),
        ("userIdentity.userName|exists", True, True),
        ("userIdentity.arn|exists", False, True),
        ("requestParameters.userName|fieldref", "userIdentity.userName", True),
        ("eventName|fieldref", "userIdentity.userName", False),
    ],
)
def test_field(spec, value, want):
    assert compile_field(spec, value)(EV) is want


def test_wildcard_escape():
    ev = {"k": "a*b"}
    assert compile_field("k", r"a\*b")(ev)
    assert not compile_field("k", r"a\*b")({"k": "axxb"})


@pytest.mark.parametrize(
    "spec, value, err",
    [
        ("x|nope", "a", "unsupported modifier"),
        ("x|contains|startswith", "a", "only one of"),
        ("x|gte", "high", "needs a number"),
        ("x|re", "(", "bad regex"),
        ("x|cidr", "300.0.0.0/8", "bad cidr"),
        ("x|exists", "yes", "takes true or false"),
        ("x", [], "empty value list"),
        ("x", {"nested": 1}, "values must be scalars"),
        ("|contains", "a", "empty field name"),
    ],
)
def test_field_errors(spec, value, err):
    with pytest.raises(RuleError, match=err):
        compile_field(spec, value)


def test_selection_map_is_and():
    sel = compile_selection("s", {"eventSource": "s3.amazonaws.com", "eventName": "PutBucketAcl"})
    assert not sel(EV)


def test_selection_list_is_or():
    sel = compile_selection("s", [{"eventName": "PutBucketAcl"}, {"eventName": "PutBucketPolicy"}])
    assert sel(EV)


@pytest.mark.parametrize("body", [{}, [], ["keyword"], "string"])
def test_selection_errors(body):
    with pytest.raises(RuleError):
        compile_selection("s", body)
