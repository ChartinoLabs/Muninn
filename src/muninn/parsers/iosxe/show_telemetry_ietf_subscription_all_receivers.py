"""Parse IOS-XE receivers across telemetry subscriptions."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import UNSET
from ._fields import add, counter_value, report_cells
from .show_telemetry_connection_all import ConnectionIndex
from .show_telemetry_ietf_subscription import SubscriptionId
from .show_telemetry_receiver_name import ReceiverName, receiver_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_ietf_subscription_all_receivers import (
        ShowTelemetryIetfSubscriptionAllReceiversResultWithNulls,
    )


class ReceiverState(TypedDict):
    """Attempts and receiver state for a connection."""

    attempts: NotRequired[int]
    state: str
    explanation: NotRequired[str]
    status: NotRequired[str]


class ShowTelemetryIetfSubscriptionAllReceiversResult(TypedDict):
    """Receiver states by subscription ID, receiver name, and index."""

    subscriptions: dict[
        SubscriptionId, dict[ReceiverName, dict[ConnectionIndex, ReceiverState]]
    ]


def _row(line: str, header: str) -> tuple[str, str, str, ReceiverState]:
    starts = [m.start() for m in re.finditer(r"Subscription ID|\S+", header)]
    sid, name, index, *attempts, state, message = report_cells(line, starts)
    if (
        not sid.isdecimal()
        or not re.fullmatch(r"\S+", name)
        or not index.isdecimal()
        or not state
    ):
        raise ValueError(f"Invalid subscription receiver: {line}")
    entry = ReceiverState(state=state)
    if attempts and (count := counter_value(attempts[0], line)) is not None:
        entry["attempts"] = count
    if message and message.casefold() not in UNSET:
        if header.endswith("Status"):
            entry["status"] = message
        else:
            entry["explanation"] = message
    return sid, name, index, entry


@register(OS.CISCO_IOSXE, "show telemetry ietf subscription all receivers")
class ShowTelemetryIetfSubscriptionAllReceiversParser(
    BaseParser[
        ShowTelemetryIetfSubscriptionAllReceiversResult,
        "ShowTelemetryIetfSubscriptionAllReceiversResultWithNulls",
    ]
):
    """Parse IOS-XE receivers across telemetry subscriptions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryIetfSubscriptionAllReceiversResult:
        """Read both the Explanation and Attempts/Status layouts."""
        lines = receiver_lines(output)
        if lines and lines[0] == "Telemetry subscription receivers:":
            lines.pop(0)
        if not lines or " ".join(lines[0].split()) not in {
            "Subscription ID Name Index State Explanation",
            "Subscription ID Name Index Attempts State Status",
        }:
            raise ValueError(f"Invalid receiver header: {lines[:1]}")
        header = lines.pop(0)
        result = ShowTelemetryIetfSubscriptionAllReceiversResult(subscriptions={})
        for line in lines:
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            sid, name, index, entry = _row(line, header)
            receivers = result["subscriptions"].setdefault(sid, {})
            add(receivers.setdefault(name, {}), index, entry, line)
        if not result["subscriptions"]:
            raise ValueError("Missing subscription receivers")
        return result
