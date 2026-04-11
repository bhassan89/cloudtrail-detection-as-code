"""Run compiled rules over events."""

from __future__ import annotations

from dataclasses import dataclass

from .events import CLOUDTRAIL, Event
from .fields import lookup
from .rules import LEVELS, Rule


@dataclass
class Match:
    rule: Rule
    event: Event

    @property
    def summary(self) -> dict[str, str]:
        return summarize(self.event)


def _first(data: dict, *paths: str) -> str:
    for p in paths:
        for v in lookup(data, p):
            if v not in (None, ""):
                return str(v)
    return ""


def summarize(ev: Event) -> dict[str, str]:
    d = ev.data
    if ev.source == CLOUDTRAIL:
        actor = _first(d, "userIdentity.arn", "userIdentity.principalId")
        if not actor and _first(d, "userIdentity.type") == "AWSAccount":
            actor = "account:" + _first(d, "userIdentity.accountId")
        return {
            "time": _first(d, "eventTime"),
            "account": _first(d, "recipientAccountId", "userIdentity.accountId"),
            "region": _first(d, "awsRegion"),
            "actor": actor,
            "event": _first(d, "eventName"),
            "source_ip": _first(d, "sourceIPAddress"),
        }
    return {
        "time": _first(d, "updatedAt", "createdAt"),
        "account": _first(d, "accountId"),
        "region": _first(d, "region"),
        "actor": _first(d, "resource.accessKeyDetails.userName", "resource.instanceDetails.instanceId"),
        "event": _first(d, "type"),
        "source_ip": _first(
            d,
            "service.action.awsApiCallAction.remoteIpDetails.ipAddressV4",
            "service.action.networkConnectionAction.remoteIpDetails.ipAddressV4",
        ),
    }


def applies(rule: Rule, ev: Event) -> bool:
    return rule.product == "aws" and rule.service == ev.source


def scan(rules: list[Rule], events: list[Event], min_level: str = "informational") -> list[Match]:
    floor = LEVELS.index(min_level)
    out: list[Match] = []
    for ev in events:
        for rule in rules:
            if rule.level in LEVELS and LEVELS.index(rule.level) < floor:
                continue
            if applies(rule, ev) and rule.match(ev.data):
                out.append(Match(rule, ev))
    return out
