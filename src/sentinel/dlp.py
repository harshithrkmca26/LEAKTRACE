"""Deterministic DLP policy evaluation core; this module never performs transfer blocking."""

from dataclasses import dataclass
from enum import StrEnum
import ntpath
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
    approved_destination_required: bool = False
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
    approved_destinations: Iterable[str] = (),
) -> DlpDecision:
    """Select the highest-priority matching rule, breaking ties toward restriction.

    A missing applicable policy denies the transfer request as a policy decision. This
    result is advisory until connected to a supported enforcement control point.
    """
    normalized_destination = normalize_destination(destination)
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
    if (
        selected.action == DlpAction.ALLOW
        and selected.approved_destination_required
        and normalized_destination not in {normalize_destination(item) for item in approved_destinations}
    ):
        return DlpDecision(
            action=DlpAction.REQUIRE_APPROVAL,
            rule_id=selected.rule_id,
            reason=f"Policy {selected.rule_id} requires an approved destination or an explicit approval.",
        )
    return DlpDecision(
        action=selected.action,
        rule_id=selected.rule_id,
        reason=f"Policy {selected.rule_id} matched {classification.value} data on {channel.value}.",
    )


def normalize_destination(value: str) -> str:
    if any(not char.isprintable() for char in value):
        raise ValueError("destination must contain printable characters")
    normalized = value.strip().casefold()
    if not normalized or len(normalized) > 512:
        raise ValueError("destination must be 1–512 printable characters")
    return normalized


def normalize_resource_key(value: str) -> str:
    """Normalize a monitored Windows path while rejecting whole-drive/UNC scopes."""
    if any(not char.isprintable() for char in value):
        raise ValueError("resource_key must contain printable characters")
    value = value.strip()
    if len(value) > 1024 or len(value) < 4 or value[1:3] != ":\\" or not ntpath.isabs(value):
        raise ValueError("resource_key must be an absolute, drive-based Windows path")
    normalized = ntpath.normcase(ntpath.normpath(value))
    if len(normalized) == 3 and normalized[1:3] == ":\\":
        raise ValueError("resource_key must identify a scoped path, not a drive root")
    return normalized
