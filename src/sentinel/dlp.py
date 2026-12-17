"""Deterministic DLP policy evaluation core; this module never performs transfer blocking."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Iterable


class Classification(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    HIGHLY_CONFIDENTIAL = "HIGHLY_CONFIDENTIAL"


class SharingChannel(StrEnum):
    USB = "USB"
    CLOUD = "CLOUD"
    EMAIL = "EMAIL"
    EXTERNAL_SHARE = "EXTERNAL_SHARE"
    OTHER = "OTHER"


class DlpAction(StrEnum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


@dataclass(frozen=True)
class DlpRule:
    rule_id: str
    classification: Classification
    channel: SharingChannel
    action: DlpAction
    priority: int = 0
    destination: str | None = None
    enabled: bool = True


@dataclass(frozen=True)
class DlpDecision:
    action: DlpAction
    rule_id: str | None
    reason: str
    enforcement_status: str = "not_enforced"


_RESTRICTIVENESS = {
    DlpAction.ALLOW: 0,
    DlpAction.REQUIRE_APPROVAL: 1,
    DlpAction.DENY: 2,
}


def evaluate_transfer(
    *,
    classification: Classification,
    channel: SharingChannel,
    destination: str,
    rules: Iterable[DlpRule],
) -> DlpDecision:
    """Select the highest-priority matching rule, breaking ties toward restriction.

    A missing applicable policy denies the transfer request as a policy decision. This
    result is advisory until connected to a supported enforcement control point.
    """
    normalized_destination = destination.strip().casefold()
    matches = [
        rule
        for rule in rules
        if rule.enabled
        and rule.classification == classification
        and rule.channel == channel
        and (rule.destination is None or rule.destination.strip().casefold() == normalized_destination)
    ]
    if not matches:
        return DlpDecision(
            action=DlpAction.DENY,
            rule_id=None,
            reason="No applicable sharing policy is configured; fail closed.",
        )

    selected = max(
        matches,
        key=lambda rule: (rule.priority, rule.destination is not None, _RESTRICTIVENESS[rule.action]),
    )
    return DlpDecision(
        action=selected.action,
        rule_id=selected.rule_id,
        reason=f"Policy {selected.rule_id} matched {classification.value} data on {channel.value}.",
    )
