# cloudtrail-detection-as-code

Sigma detection rules for AWS CloudTrail and GuardDuty, with synthetic
attack logs and pytest to check that each rule fires when it should and
stays quiet when it shouldn't.

## Rules so far

| Rule | What it catches |
|---|---|
| cloudtrail_logging_tampered | StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors |
| root_console_login | successful console sign-in as root |
| console_login_without_mfa | IAM user console sign-in with MFAUsed No |
| iam_access_key_for_other_user | CreateAccessKey where userName is not the caller |
| iam_admin_policy_attached | AdministratorAccess attached to a user, group or role |

## Tests

    python3 -m venv .venv
    .venv/bin/pip install -e '.[dev]'
    .venv/bin/pytest

Each rule in `rules/` needs `tests/fixtures/<rule>/attack.json` (every
event must match) and `benign.json` (no event may match).
