import json
from pathlib import Path

from ctdetect.cli import main
from ctdetect.rules import rule_files

ROOT = Path(__file__).resolve().parent.parent
RULES = str(ROOT / "rules")
FIX = ROOT / "tests" / "fixtures"
N_RULES = len(rule_files(ROOT / "rules"))


def test_scan_table(capsys):
    rc = main(["scan", str(FIX / "root_console_login" / "attack.json"), "--rules", RULES])
    out = capsys.readouterr()
    assert rc == 1
    assert out.out.splitlines()[0].split() == ["LEVEL", "RULE", "TIME", "ACCOUNT", "ACTOR", "EVENT", "SOURCE"]
    assert "root_console_login" in out.out
    assert f"2 events, {N_RULES} rules, 2 matches" in out.err


def test_scan_json(capsys):
    rc = main(["scan", str(FIX / "iam_admin_policy_attached" / "attack.json"), "--rules", RULES, "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert len(data) == 3
    first = data[0]
    assert first["rule"]["name"] == "iam_admin_policy_attached"
    assert first["rule"]["level"] == "high"
    assert first["rule"]["attack"] == ["T1098.003"]
    assert first["log"] == "cloudtrail"
    assert first["event"] == "AttachUserPolicy"
    assert first["actor"] == "arn:aws:iam::123456789012:user/svc-backup"
    assert first["origin"].endswith("attack.json#0")


def test_scan_clean_exits_zero(capsys):
    rc = main(["scan", str(FIX / "root_console_login" / "benign.json"), "--rules", RULES])
    assert rc == 0
    assert capsys.readouterr().out == "no matches\n"


def test_fail_on_and_min_level(capsys):
    attack = str(FIX / "console_login_without_mfa" / "attack.jsonl")
    assert main(["scan", attack, "--rules", RULES, "--fail-on", "high"]) == 0
    assert main(["scan", attack, "--rules", RULES, "--fail-on", "none"]) == 0
    assert main(["scan", attack, "--rules", RULES]) == 1
    capsys.readouterr()
    assert main(["scan", attack, "--rules", RULES, "--min-level", "high"]) == 0
    assert capsys.readouterr().out == "no matches\n"


def test_scan_output_file(tmp_path, capsys):
    out = tmp_path / "r.json"
    main(["scan", str(FIX), "--rules", RULES, "--format", "json", "-o", str(out), "--fail-on", "none"])
    data = json.loads(out.read_text())
    assert capsys.readouterr().out == ""
    # every rule fires at least once across the attack fixtures
    assert len({m["rule"]["name"] for m in data}) == N_RULES


def test_scan_bad_input(tmp_path, capsys):
    bad = tmp_path / "x.json"
    bad.write_text("{")
    assert main(["scan", str(bad), "--rules", RULES]) == 2
    assert "ctdetect:" in capsys.readouterr().err


def test_scan_bad_rule(tmp_path, capsys):
    (tmp_path / "r.yml").write_text("detection:\n  condition: nothing\n")
    assert main(["scan", str(FIX), "--rules", str(tmp_path)]) == 2
    assert "unknown selection" in capsys.readouterr().err


def test_scan_no_rules(tmp_path, capsys):
    assert main(["scan", str(FIX), "--rules", str(tmp_path)]) == 2


def test_validate_ok(capsys):
    assert main(["validate", RULES]) == 0
    assert f"{N_RULES} rules, 0 problems" in capsys.readouterr().err


def test_validate_reports(tmp_path, capsys):
    (tmp_path / "Bad-Name.yml").write_text(
        "title: x\nid: 1\nlevel: urgent\nlogsource: {product: aws, service: cloudtrail}\n"
        "detection:\n  sel:\n    eventName: X\n  condition: sel\n"
    )
    assert main(["validate", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "is not a UUID" in out
    assert "level 'urgent'" in out
    assert "lower_snake_case" in out


def test_scan_guardduty_json(capsys):
    path = FIX / "guardduty_credential_exfiltration" / "attack.json"
    rc = main(["scan", str(path), "--rules", RULES, "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    names = sorted({m["rule"]["name"] for m in data})
    assert names == ["guardduty_credential_exfiltration", "guardduty_high_severity_finding"]
    first = data[0]
    assert first["rule"]["level"] == "critical"
    assert first["rule"]["attack"] == ["T1552.005"]
    assert first["log"] == "guardduty"
    assert first["actor"] == "web-instance-role"
    assert first["source_ip"] == "198.51.100.77"
