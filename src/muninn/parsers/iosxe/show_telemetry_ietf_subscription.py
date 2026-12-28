"""Parse IOS-XE telemetry subscription tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import UNSET
from ._fields import add, cli_lines, report_cells

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_ietf_subscription import (
        ShowTelemetryIetfSubscriptionResultWithNulls,
    )

SubscriptionId = Annotated[str, SchemaDoc("Telemetry subscription ID.")]


class Subscription(TypedDict):
    """Type, state, and the column selected by the table heading."""

    type: NotRequired[str]
    state: NotRequired[str]
    filter_type: NotRequired[str]
    status: NotRequired[str]
    state_description: NotRequired[str]


class ShowTelemetryIetfSubscriptionResult(TypedDict):
    """Subscriptions by ID."""

    subscriptions: dict[SubscriptionId, Subscription]


_COLUMNS = {
    "ID Type State Filter type": "filter_type",
    "ID Type State Status": "status",
    "ID Type State State Description": "state_description",
}


@register(OS.CISCO_IOSXE, "show telemetry ietf subscription all")
@register(OS.CISCO_IOSXE, "show telemetry ietf subscription dynamic")
@register(OS.CISCO_IOSXE, "show telemetry ietf subscription dynamic brief")
@register(
    OS.CISCO_IOSXE,
    r"show telemetry connection (?P<index>\d+) subscription",
    doc_template="show telemetry connection <index> subscription",
)
@register(
    OS.CISCO_IOSXE,
    r"show telemetry ietf subscription (?P<id>\d+)(?: brief)?",
    doc_template="show telemetry ietf subscription <id> [brief]",
)
class ShowTelemetryIetfSubscriptionParser(
    BaseParser[
        ShowTelemetryIetfSubscriptionResult,
        "ShowTelemetryIetfSubscriptionResultWithNulls",
    ]
):
    """Parse IOS-XE telemetry subscription tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryIetfSubscriptionResult:
        """Distinguish status text from filter types and connection descriptions."""
        lines = cli_lines(output)
        if lines and lines[0] == "Telemetry subscription brief":
            lines.pop(0)
        if not lines or not (key := _COLUMNS.get(" ".join(lines[0].split()))):
            raise ValueError(f"Invalid subscription header: {lines[:1]}")
        starts = [m.start() for m in re.finditer(r"\S+", lines[0])][:4]
        entries: dict[str, Subscription] = {}
        for line in lines[1:]:
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            columns = re.split(r"\s{2,}", line, maxsplit=3)
            if len(columns) != 4 or " " in columns[1]:
                columns = report_cells(line, starts)
            sid, kind, state, value = columns
            fields = {
                label: text
                for label, text in (("type", kind), ("state", state), (key, value))
                if text and text.casefold() not in UNSET
            }
            if not sid.isdecimal() or not fields:
                raise ValueError(f"Invalid subscription: {line}")
            add(entries, sid, cast(Subscription, fields), line)
        if not entries:
            raise ValueError("Missing subscriptions")
        return ShowTelemetryIetfSubscriptionResult(subscriptions=entries)
