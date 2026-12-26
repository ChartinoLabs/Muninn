"""Parse IOS-XE show call-home events output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_call_home import AlertGroupName, ProfileName
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_events import (
        ShowCallHomeEventsResultWithNulls,
    )


InternalIndex = Annotated[
    str, SchemaDoc("Internal event index as printed, including the slash.")
]


class Event(TypedDict, total=False):
    """One active event subscription."""

    severity: str
    subscription: str
    last_triggered_time: str


class ShowCallHomeEventsResult(TypedDict):
    """Active events by profile, alert group, and internal index."""

    profiles: dict[ProfileName, dict[AlertGroupName, dict[InternalIndex, Event]]]


def _event(row: re.Match[str], starts: list[int]) -> Event:
    # Measure from the index so a long profile can shift the entire row.
    tail = " " * (row.end(4) - row.start(3)) + (row[5] or "")
    extra, severity, subscription, trigger = cells(tail, starts)
    if extra or any(
        " " in v and not is_placeholder(v) for v in (severity, subscription)
    ):
        compact = re.fullmatch(
            rf"({CELL})\s+({CELL})(?:\s+(.+))?", (row[5] or "").strip()
        )
        if not compact:
            raise ValueError(f"Invalid event values: {row[0]}")
        severity, subscription, trigger = compact.groups("")
    entry = Event()
    if not is_placeholder(severity):
        entry["severity"] = severity
    if not is_placeholder(subscription):
        entry["subscription"] = subscription
    if not is_placeholder(trigger):
        entry["last_triggered_time"] = trigger
    return entry


@register(OS.CISCO_IOSXE, "show call-home events")
class ShowCallHomeEventsParser(
    BaseParser[ShowCallHomeEventsResult, "ShowCallHomeEventsResultWithNulls"]
):
    """Parse show call-home events on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeEventsResult:
        """Read show call-home events output."""
        lines = Lines(output, "show call-home events")
        lines.expect("Active event list:")
        header = lines.expect(
            r"Profile\s+Alert Group\s+Internal Index\s+Severity"
            r"\s+Subscription\s+Last Triggered Time"
        )[0]
        width = header.index("Alert Group")
        # Allow for the one-character offset of labels from the data.
        index = header.index("Internal Index")
        starts = [0] + [
            header.index(label) - index
            for label in ("Severity", "Subscription", "Last Triggered Time")
        ]
        lines.expect("-+")
        result = ShowCallHomeEventsResult(profiles={})
        while lines.rows:
            line = lines.rows.popleft()
            if len(line) >= width and " " not in line and lines.rows:
                line += " " + lines.rows.popleft()
            row = re.fullmatch(
                rf"(\S+\s+|\S{{{width}}})(\S+)\s+(\d+)\s*/\s*(\d+)(\s+.*)?",
                line,
            )
            if row is None:
                raise ValueError(f"Invalid event row: {line}")
            entry = _event(row, starts)
            groups = result["profiles"].setdefault(row[1].rstrip(), {})
            add(groups.setdefault(row[2], {}), f"{row[3]}/{row[4]}", entry, line)
        if not result["profiles"]:
            raise ValueError("Missing active events")
        return result
