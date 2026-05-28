import gzip
import json

import pytest

from ctdetect.events import CLOUDTRAIL, GUARDDUTY, InputError, load_file, load_paths, parse_text

CT = {"eventVersion": "1.09", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser"}
GD = {"SchemaVersion": "2.0", "Type": "Recon:EC2/PortProbeUnprotectedPort", "Severity": 2, "Resource": {}}


def test_records_wrapper():
    evs = parse_text(json.dumps({"Records": [CT, CT]}), "f.json")
    assert [e.source for e in evs] == [CLOUDTRAIL, CLOUDTRAIL]
    assert evs[1].origin == "f.json#1"


def test_findings_wrapper():
    evs = parse_text(json.dumps({"Findings": [GD]}), "f.json")
    assert [e.source for e in evs] == [GUARDDUTY]


def test_lookup_events_output():
    doc = {"Events": [{"EventId": "x", "CloudTrailEvent": json.dumps(CT)}, {"CloudTrailEvent": "{broken"}]}
    evs = parse_text(json.dumps(doc), "f.json")
    assert len(evs) == 1 and evs[0].data["eventName"] == "CreateUser"


def test_eventbridge():
    ct = {"detail-type": "AWS API Call via CloudTrail", "detail": CT}
    gd = {"detail-type": "GuardDuty Finding", "detail": {k.lower(): v for k, v in GD.items()}}
    evs = parse_text(json.dumps([ct, gd]), "f.json")
    assert [e.source for e in evs] == [CLOUDTRAIL, GUARDDUTY]


def test_single_record_and_unknown_skipped():
    assert len(parse_text(json.dumps(CT), "f.json")) == 1
    assert parse_text(json.dumps({"hello": "world"}), "f.json") == []


def test_jsonl(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text(json.dumps(CT) + "\n\n" + json.dumps({"Records": [CT]}) + "\n")
    assert len(load_file(p)) == 2


def test_jsonl_error_has_line(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text(json.dumps(CT) + "\nnot json\n")
    with pytest.raises(InputError, match=r"a.jsonl:2"):
        load_file(p)


def test_gzip(tmp_path):
    p = tmp_path / "123456789012_CloudTrail_us-east-1_20260512T0215Z_abc.json.gz"
    p.write_bytes(gzip.compress(json.dumps({"Records": [CT]}).encode()))
    assert len(load_file(p)) == 1


def test_bad_json(tmp_path):
    p = tmp_path / "a.json"
    p.write_text("{")
    with pytest.raises(InputError):
        load_file(p)


def test_directory(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.json").write_text(json.dumps({"Records": [CT]}))
    (tmp_path / "b.jsonl").write_text(json.dumps(CT) + "\n")
    (tmp_path / "notes.txt").write_text("ignored")
    assert len(load_paths([tmp_path])) == 2
