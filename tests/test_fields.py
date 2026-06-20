from ctdetect.fields import lookup

EV = {
    "userIdentity": {"type": "IAMUser", "userName": "alice"},
    "requestParameters": {
        "ipPermissions": {
            "items": [
                {"fromPort": 443, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}},
                {"fromPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}, {"cidrIp": "1.2.3.4/32"}]}},
            ]
        },
        "x-amz-acl": ["public-read"],
        "a.b": "dotted",
    },
    "Severity": 8,
}


def test_simple_path():
    assert lookup(EV, "userIdentity.type") == ["IAMUser"]


def test_missing():
    assert lookup(EV, "userIdentity.arn") == []
    assert lookup(EV, "nope.deeper") == []


def test_fans_out_over_lists():
    assert lookup(EV, "requestParameters.ipPermissions.items.fromPort") == [443, 22]
    assert lookup(EV, "requestParameters.ipPermissions.items.ipRanges.items.cidrIp") == [
        "10.0.0.0/8",
        "0.0.0.0/0",
        "1.2.3.4/32",
    ]


def test_leaf_list_flattened():
    assert lookup(EV, "requestParameters.x-amz-acl") == ["public-read"]


def test_case_insensitive_fallback():
    assert lookup(EV, "severity") == [8]
    assert lookup(EV, "USERIDENTITY.username") == ["alice"]


def test_escaped_dot():
    assert lookup(EV, r"requestParameters.a\.b") == ["dotted"]
