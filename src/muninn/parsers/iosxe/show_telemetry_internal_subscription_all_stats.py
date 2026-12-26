"""Parse IOS-XE telemetry subscription statistics by connection."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import add, counter_value, is_placeholder, sparse_row
from ._switching import table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_internal_subscription_all_stats import (
        ShowTelemetryInternalSubscriptionAllStatsResultWithNulls,
    )


SubscriptionId = Annotated[str, SchemaDoc("Telemetry subscription ID.")]
ConnectionInfo = Annotated[
    str, SchemaDoc("Connection info printed for a subscription.")
]


class Statistics(TypedDict):
    """Message and record counters."""

    msgs_sent: NotRequired[int]
    msgs_drop: NotRequired[int]
    records_sent: NotRequired[int]


class ShowTelemetryInternalSubscriptionAllStatsResult(TypedDict):
    """Statistics by subscription ID and connection info."""

    subscriptions: dict[SubscriptionId, dict[ConnectionInfo, Statistics]]


_HEADINGS = (
    "Telemetry subscription stats:",
    "Subscription ID Msgs Sent Msgs Drop Records Sent Connection Info",
)
_ROW = re.compile(rf"(\d+)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})\s+(.+)")


@register(OS.CISCO_IOSXE, "show telemetry internal subscription all stats")
class ShowTelemetryInternalSubscriptionAllStatsParser(
    BaseParser[
        ShowTelemetryInternalSubscriptionAllStatsResult,
        "ShowTelemetryInternalSubscriptionAllStatsResultWithNulls",
    ]
):
    """Parse telemetry subscription statistics by connection."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryInternalSubscriptionAllStatsResult:
        """Keep separate counters for each subscription and connection."""
        subscriptions: dict[str, dict[str, Statistics]] = {}
        body = "\n".join(
            sparse_row(line, (16, 27, 38, 51)) if line.strip()[:1].isdigit() else line
            for line in output.splitlines()
        )
        for row in table_rows(body, _HEADINGS, _ROW):
            if is_placeholder(row[5]):
                raise ValueError(f"Missing connection info: {row[0]}")
            entry = Statistics()
            if (sent := counter_value(row[2], row[0])) is not None:
                entry["msgs_sent"] = sent
            if (dropped := counter_value(row[3], row[0])) is not None:
                entry["msgs_drop"] = dropped
            if (records := counter_value(row[4], row[0])) is not None:
                entry["records_sent"] = records
            add(subscriptions.setdefault(row[1], {}), row[5], entry, row[0])
        if not subscriptions:
            raise ValueError("No subscription statistics")
        return ShowTelemetryInternalSubscriptionAllStatsResult(
            subscriptions=subscriptions
        )
