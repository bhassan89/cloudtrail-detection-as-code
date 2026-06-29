# cloudtrail-detection-as-code

Detection rules for AWS CloudTrail and GuardDuty, written in Sigma, with a
small Python engine to run them and a test suite that proves each rule fires
on a synthetic attack and stays quiet on normal activity.

The point is to treat detections like code: every rule is a reviewed file,
every rule has fixtures, and CI fails when a rule stops matching the attack
it was written for or starts matching benign traffic.

## Threat model

An attacker has some foothold in an AWS account: a leaked IAM user key, a
phished console password, stolen instance role credentials, or a vendor
integration with a trust policy that is wider than it should be. From there
the usual playbook is:

1. Get in (console login, AssumeRole from outside, stolen session).
2. Hold on (create keys for other users, attach admin).
3. Blind the defenders (stop CloudTrail, delete GuardDuty).
4. Take or destroy data (open S3 buckets, read secrets, delete KMS keys,
   open SSH to the internet).

The rules cover steps of that chain that leave a single, clear CloudTrail
event, plus the GuardDuty findings that cover what CloudTrail alone can't
see (credential use from outside AWS, crypto mining). They are written for
a team that ships CloudTrail to S3 or a SIEM and wants detections that are
testable offline.

Out of scope: data events at volume (S3 GetObject, Lambda Invoke), behaviour
over time (bursts, first-seen), and anything that needs state across events.
See Limitations.

## What it checks

| Rule | Log | Level | ATT&CK |
|---|---|---|---|
| cloudtrail_logging_tampered | CloudTrail | high | T1562.008 |
| root_console_login | CloudTrail | high | T1078.004 |
| console_login_without_mfa | CloudTrail | medium | T1078.004 |
| iam_access_key_for_other_user | CloudTrail | medium | T1098.001 |
| iam_admin_policy_attached | CloudTrail | high | T1098.003 |
| s3_bucket_policy_public | CloudTrail | high | T1537, T1530 |
| s3_bucket_acl_public | CloudTrail | high | T1530 |
| s3_public_access_block_removed | CloudTrail | medium | T1562 |
| guardduty_detector_disabled | CloudTrail | high | T1562.001 |
| kms_key_deletion_scheduled | CloudTrail | medium | T1485, T1486 |
| ec2_security_group_admin_ports_open | CloudTrail | high | T1562.007, T1133 |
| sts_assume_role_external_account | CloudTrail | medium | T1078.004, T1550.001 |
| secretsmanager_secret_read_by_user | CloudTrail | low | T1555.006 |
| guardduty_high_severity_finding | GuardDuty | high | T1078.004 |
| guardduty_credential_exfiltration | GuardDuty | critical | T1552.005 |

Rules live in `rules/cloudtrail/` and `rules/guardduty/`. Most rules drop
events that carry an `errorCode`: a denied StopLogging is interesting, but
it is a different alert (recon / permission probing) from a trail that was
actually stopped.

`sts_assume_role_external_account` has an allowlist of account ids in
`filter_known_accounts`. Edit it for your organization before using it.

## Install

    python3 -m venv .venv
    .venv/bin/pip install -e '.[dev]'

or `make setup`. Python 3.11 or newer. The only runtime dependency is PyYAML.

## Usage

    ctdetect scan FILE_OR_DIR... [--rules rules/] [--format table|json]
                                 [--min-level LEVEL] [--fail-on LEVEL] [-o FILE]
    ctdetect validate [rules/]

Inputs, as `.json`, `.jsonl`/`.ndjson`, or gzip of either (detected by magic
bytes, so CloudTrail's `.json.gz` S3 objects work as they are):

- CloudTrail S3 delivery files: `{"Records": [...]}`
- `aws cloudtrail lookup-events` output: `{"Events": [{"CloudTrailEvent": "..."}]}`
- `aws guardduty get-findings` output: `{"Findings": [...]}`
- EventBridge events (`detail-type` + `detail`) for either service
- a bare list or a single record, or one of the above per line in JSONL

Directories are walked recursively. Records that are neither a CloudTrail
event nor a GuardDuty finding are skipped.

Flags:

    --rules PATH        rule file or directory, repeatable (default rules/)
    --format FMT        table (default) or json
    --min-level LEVEL   skip rules below LEVEL (default informational)
    --fail-on LEVEL     exit 1 if a match is at or above LEVEL (default low, "none" disables)
    -o FILE             write the report to FILE

Exit code is 0 when clean, 1 when matches meet `--fail-on` (or `validate`
found problems), 2 on bad input or a rule that does not compile.

## Example

    $ ctdetect scan tests/fixtures/*/attack.json* --min-level high
    LEVEL     RULE                               TIME                      ACCOUNT       ACTOR                                      EVENT
    CRITICAL  guardduty_credential_exfiltration  2026-06-18T04:11:00.000Z  123456789012  web-instance-role                          UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS
    HIGH      root_console_login                 2026-04-20T23:41:10Z      123456789012  arn:aws:iam::123456789012:root             ConsoleLogin
    HIGH      iam_admin_policy_attached          2026-05-03T21:14:00Z      123456789012  arn:aws:iam::123456789012:user/svc-backup  AttachUserPolicy
    HIGH      s3_bucket_policy_public            2026-05-06T22:40:00Z      123456789012  arn:aws:iam::123456789012:user/svc-backup  PutBucketPolicy
    HIGH      cloudtrail_logging_tampered        2026-05-12T02:14:09Z      123456789012  arn:aws:iam::123456789012:user/svc-backup  StopLogging
    ...
    37 events, 15 rules, 28 matches

(SOURCE column trimmed.) JSON output is a list of matches:

    {
      "rule": {"id": "bd757279-...", "name": "kms_key_deletion_scheduled",
               "title": "KMS Key Scheduled For Deletion Or Disabled",
               "level": "medium", "attack": ["T1485", "T1486"]},
      "origin": "tests/fixtures/kms_key_deletion_scheduled/attack.json#1",
      "log": "cloudtrail",
      "time": "2026-05-12T02:19:30Z", "account": "123456789012", "region": "us-east-1",
      "actor": "arn:aws:iam::123456789012:user/svc-backup",
      "event": "DisableKey", "source_ip": "185.220.101.4",
      "event_id": "ad11319b-..."
    }

## Writing a rule

1. Copy an existing rule in `rules/cloudtrail/` or `rules/guardduty/`. The
   file name (lower_snake_case) is the rule's short name in output and the
   name of its fixture directory.
2. Give it a fresh `id` (`uuidgen | tr A-Z a-z`), a title, a description of
   what the attacker is doing and why it matters, `level`, `status`,
   `falsepositives`, and at least one ATT&CK technique tag
   (`attack.t1562.008`). Tactic tags (`attack.defense_evasion`) are optional.
3. Write the detection. Field names are dotted paths into the record, the
   same names you see in the raw CloudTrail JSON.
4. Add `tests/fixtures/<rule_name>/attack.json` with every variant the rule
   must catch, and `benign.json` with the near misses it must not: the
   same API call by the deployer role, the failed (AccessDenied) attempt,
   the read-only sibling call. Real events with ids and IPs swapped out are
   the best fixtures.
5. `make test`. The rule tests find new rules on their own; a rule with no
   fixtures fails.

Supported Sigma:

| Feature | Example |
|---|---|
| map = AND of fields | `eventSource: kms.amazonaws.com` and `eventName: DisableKey` |
| list of values = OR | `eventName: [StopLogging, DeleteTrail]` |
| list of maps = OR | `selection: [{a: 1}, {b: 2}]` |
| wildcards in plain values | `eventName: Put*Policy` (`\*` for a literal star) |
| `\|contains` `\|startswith` `\|endswith` | case-insensitive |
| `\|re` | Python regex, `search`, case-sensitive |
| `\|all` | every value in the list must match |
| `\|gt` `\|gte` `\|lt` `\|lte` | numeric compare (GuardDuty severity) |
| `\|cidr` | `sourceIPAddress\|cidr: 10.0.0.0/8` |
| `\|exists` | `errorCode\|exists: true` |
| `\|fieldref` | compare to another field in the same event |
| `null` | field missing or null |
| condition | `and`, `or`, `not`, parentheses, `1 of sel_*`, `all of sel_*`, `1 of them` |

Matching is case-insensitive for plain values, as in Sigma. Numbers and
booleans compare by value, so `fromPort: 22` matches `22` and `"22"`.

When a path goes through a list (`ipPermissions.items[]`), the engine checks
every element and the field matches if any element does.

`ctdetect validate` (and `tests/test_lint.py`) checks that each rule has
all required fields, a canonical UUID id unique across the set, a unique
title, a valid `level` and `status`, `logsource.product: aws` with service
`cloudtrail` or `guardduty`, an ATT&CK technique tag, a parseable date, and
no selection that the condition never uses.

## Design notes

- The engine compiles each rule once into Python closures. No Sigma
  backend, no SIEM query language: the same rules could be converted with
  pySigma later, and the fixtures would still be the test of record.
- Rules are bound to a log by `logsource.service`. A CloudTrail rule never
  sees a GuardDuty finding and the other way round, so a GuardDuty rule on
  `Type` does not accidentally match a CloudTrail field of the same name.
- Key lookup falls back to a case-insensitive match. The GuardDuty API
  returns `Severity`, EventBridge delivers `severity`; one rule covers both.
- Attack fixtures assert that every event fires, not just one, so each
  fixture doubles as a list of variants the rule promises to catch.

## Limitations

- No aggregation (`| count() by ... > N`, `timeframe`). "Many GetSecretValue
  calls in five minutes" or "first console login from a new country" need
  a SIEM or a stateful stream processor. The engine rejects such rules
  instead of silently ignoring the aggregation.
- Matching across list elements is not correlated. In
  `ec2_security_group_admin_ports_open`, a request with two permissions
  (443 from 0.0.0.0/0 and 22 from 10.0.0.0/8) matches, because port 22 and
  0.0.0.0/0 both appear somewhere. Same for bucket policy statements: a
  `Principal: "*"` on a Deny statement counts. This leans towards false
  positives, not misses.
- Port ranges are not expanded. An ingress rule for ports 0-65535 is only
  caught through `ipProtocol: -1`, not through the port check.
- Keyword (full-text) selections and the `|base64`, `|windash` and similar
  modifiers are not supported.
- The fixtures are synthetic. They follow the real CloudTrail shapes, but
  field details drift between API versions; check new rules against a real
  event before trusting them.
- There is no live mode. Pull logs with `aws s3 sync` or `aws cloudtrail
  lookup-events` and scan the files.

## License

MIT
