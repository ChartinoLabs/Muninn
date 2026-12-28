"""Parse detailed IOS-XE IETF telemetry subscriptions."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import UNSET
from ._fields import add, blocks, labeled_fields, report_cells
from .show_telemetry_ietf_subscription import SubscriptionId
from .show_telemetry_ietf_subscription_receiver import ReceiverAddress, ReceiverPort
from .show_telemetry_receiver_name import ReceiverName, receiver_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_ietf_subscription_detail import (
        ShowTelemetryIetfSubscriptionDetailResultWithNulls,
    )


class Filter(TypedDict):
    """Subscription filter and selector."""

    filter_type: NotRequired[str]
    xpath: NotRequired[str]


class UpdatePolicy(TypedDict):
    """Update trigger and its parameters."""

    update_trigger: NotRequired[str]
    period: NotRequired[int]
    synch_on_start: NotRequired[str]
    dampening_period: NotRequired[int]


class LegacyReceiver(TypedDict):
    """Protocol at a receiver address and port."""

    protocol: NotRequired[str]
    protocol_profile: NotRequired[str]


class NamedReceiver(TypedDict):
    """Last transition and state for a named receiver."""

    last_state_change: NotRequired[str]
    state: str
    status: NotRequired[str]


class SubscriptionDetail(TypedDict):
    """Subscription settings and the reported receiver tables."""

    type: NotRequired[str]
    state: str
    stream: NotRequired[str]
    filter: NotRequired[Filter]
    update_policy: NotRequired[UpdatePolicy]
    encoding: NotRequired[str]
    source_vrf: NotRequired[str]
    source_address: NotRequired[str]
    notes: NotRequired[str]
    status: NotRequired[str]
    legacy_receivers: NotRequired[
        dict[ReceiverAddress, dict[ReceiverPort, LegacyReceiver]]
    ]
    named_receivers: NotRequired[dict[ReceiverName, NamedReceiver]]


class ShowTelemetryIetfSubscriptionDetailResult(TypedDict):
    """Subscriptions indexed by subscription ID."""

    subscriptions: dict[SubscriptionId, SubscriptionDetail]


_LABELS = {
    "Type": "type",
    "State": "state",
    "Stream": "stream",
    "Encoding": "encoding",
    "Source VRF": "source_vrf",
    "Source Address": "source_address",
    "Notes": "notes",
    "Status": "status",
}
_SECTIONS = {
    "Filter:": "filter",
    "Update policy:": "update_policy",
    "Legacy Receivers:": "legacy_receivers",
    "Named Receivers:": "named_receivers",
}


def _table(rows: list[str], heading: str) -> list[str]:
    if not rows or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Invalid receiver table: {rows[:1]}")
    return [line for line in rows[1:] if not SEPARATOR_DASH_RE.fullmatch(line)]


def _legacy(rows: list[str]) -> dict[str, dict[str, LegacyReceiver]]:
    entries: dict[str, dict[str, LegacyReceiver]] = {}
    lines = _table(rows, "Address Port Protocol Protocol Profile")
    starts = [m.start() for m in re.finditer(r"\S+", rows[0])][:4]
    for line in lines:
        address, port, protocol, profile = report_cells(line, starts)
        if not port.isdecimal() or " " in address or not (protocol or profile):
            raise ValueError(f"Invalid legacy receiver: {line}")
        receiver = LegacyReceiver()
        if protocol and protocol.casefold() not in UNSET:
            receiver["protocol"] = protocol
        if profile and profile.casefold() not in UNSET:
            receiver["protocol_profile"] = profile
        add(entries.setdefault(address, {}), port, receiver, line)
    return entries


def _named(rows: list[str]) -> dict[str, NamedReceiver]:
    entries: dict[str, NamedReceiver] = {}
    lines = _table(rows, "Name Last State Change State Status")
    starts = [m.start() for m in re.finditer(r"Last State Change|\S+", rows[0])]
    for line in lines:
        name, changed, state, status = report_cells(line, starts)
        if not re.fullmatch(r"\S+", name) or not state:
            raise ValueError(f"Invalid named receiver: {line}")
        receiver = NamedReceiver(state=state)
        if changed and changed.casefold() not in UNSET:
            receiver["last_state_change"] = changed
        if status and status.casefold() not in UNSET:
            receiver["status"] = status
        add(entries, name, receiver, line)
    return entries


def _section(key: str, rows: list[str]) -> object:
    if key == "legacy_receivers":
        return _legacy(rows)
    if key == "named_receivers":
        return _named(rows)
    values = [line for line in rows if line != "<none>"]
    if key == "filter":
        return labeled_fields(values, {"Filter type": "filter_type", "XPath": "xpath"})
    return labeled_fields(
        values,
        {
            "Update Trigger": "update_trigger",
            "Period": "period",
            "Synch on start": "synch_on_start",
            "Dampening period": "dampening_period",
        },
        {"period", "dampening_period"},
    )


def _subscription(lines: list[str]) -> SubscriptionDetail:
    regular: list[str] = []
    sections: dict[str, list[str]] = {}
    current = regular
    for line in lines:
        if key := _SECTIONS.get(line):
            current = []
            add(sections, key, current, line)
        elif line.partition(":")[0] in _LABELS:
            regular.append(line)
            current = regular
        else:
            current.append(line)
    fields = labeled_fields(regular, _LABELS)
    if "state" not in fields:
        raise ValueError(f"Missing subscription state: {regular}")
    for key, rows in sections.items():
        section = _section(key, rows)
        if section or key.endswith("_receivers"):
            fields[key] = section
    return cast(SubscriptionDetail, fields)


@register(OS.CISCO_IOSXE, "show telemetry ietf subscription all detail")
@register(OS.CISCO_IOSXE, "show telemetry ietf subscription dynamic detail")
@register(
    OS.CISCO_IOSXE,
    r"show telemetry ietf subscription (?P<id>\d+) detail",
    doc_template="show telemetry ietf subscription <id> detail",
)
class ShowTelemetryIetfSubscriptionDetailParser(
    BaseParser[
        ShowTelemetryIetfSubscriptionDetailResult,
        "ShowTelemetryIetfSubscriptionDetailResultWithNulls",
    ]
):
    """Parse detailed IOS-XE IETF telemetry subscriptions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryIetfSubscriptionDetailResult:
        """Read each subscription and its own filter, update policy, and receivers."""
        lines = receiver_lines(output)
        if not lines or lines.pop(0) != "Telemetry subscription detail:":
            raise ValueError("Missing subscription heading")
        result = ShowTelemetryIetfSubscriptionDetailResult(subscriptions={})
        for header, body in blocks(lines, r"Subscription ID:\s+(\d+)"):
            add(result["subscriptions"], header[1], _subscription(body), header[0])
        if not result["subscriptions"]:
            raise ValueError("Missing subscriptions")
        return result
