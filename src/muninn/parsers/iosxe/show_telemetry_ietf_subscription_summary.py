"""Parse IOS-XE IETF telemetry subscription counts."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_ietf_subscription_summary import (
        ShowTelemetryIetfSubscriptionSummaryResultWithNulls,
    )

SubscriptionType = Annotated[
    str, SchemaDoc("Subscription type or the All summary row.")
]


class SubscriptionCounts(TypedDict):
    """Reported counts for one subscription type."""

    total: int
    valid: int
    invalid: int


class ShowTelemetryIetfSubscriptionSummaryResult(TypedDict):
    """Capacity and subscription counts by type."""

    maximum_supported: int
    subscriptions: dict[SubscriptionType, SubscriptionCounts]


@register(OS.CISCO_IOSXE, "show telemetry ietf subscription summary")
class ShowTelemetryIetfSubscriptionSummaryParser(
    BaseParser[
        ShowTelemetryIetfSubscriptionSummaryResult,
        "ShowTelemetryIetfSubscriptionSummaryResultWithNulls",
    ]
):
    """Parse the IETF subscription summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryIetfSubscriptionSummaryResult:
        """Keep the reported All row alongside the individual types."""
        maximum = None
        subscriptions: dict[str, SubscriptionCounts] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if (
                not line
                or SEPARATOR_DASH_RE.fullmatch(line)
                or line == "===================="
            ):
                continue
            if " ".join(line.split()) in {
                "Subscription Summary",
                "Subscription Total Valid Invalid",
            }:
                continue
            if match := re.fullmatch(r"Maximum supported:\s+(\d+)", line):
                if maximum is not None:
                    raise ValueError(f"Duplicate maximum: {line}")
                maximum = int(match[1])
            elif match := re.fullmatch(r"(\S+(?: \S+)*)\s+(\d+)\s+(\d+)\s+(\d+)", line):
                name, total, valid, invalid = match.groups()
                if name in subscriptions:
                    raise ValueError(f"Duplicate subscription type: {line}")
                subscriptions[name] = SubscriptionCounts(
                    total=int(total), valid=int(valid), invalid=int(invalid)
                )
            else:
                raise ValueError(f"Invalid subscription summary: {line}")
        if maximum is None or not subscriptions:
            raise ValueError("Incomplete subscription summary")
        return ShowTelemetryIetfSubscriptionSummaryResult(
            maximum_supported=maximum, subscriptions=subscriptions
        )
