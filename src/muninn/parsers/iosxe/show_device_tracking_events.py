"""Parse IOS-XE show device-tracking events output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_events import (
        ShowDeviceTrackingEventsResultWithNulls,
    )


class Event(TypedDict):
    """A state machine run, transition, or binding entry change."""

    timestamp: str
    ssid: NotRequired[int]
    fsm: NotRequired[str]
    event: NotRequired[str]
    state: NotRequired[str]
    from_state: NotRequired[str]
    to_state: NotRequired[str]
    action: NotRequired[str]
    origin: NotRequired[str]
    mac_address: NotRequired[str]
    address_family: NotRequired[str]
    address: NotRequired[str]


class ShowDeviceTrackingEventsResult(TypedDict):
    """Events in CLI order, including repeated timestamps."""

    events: list[Event]


def _event(row: re.Match[str]) -> Event:
    entry = Event(timestamp=row[1])
    if row[2].isdecimal():
        entry["ssid"] = int(row[2])
    if run := re.fullmatch(
        r"FSM (.+) running for event (\S+)\s+in state (\S+)", row[3]
    ):
        entry["fsm"], entry["event"] = run[1], run[2]
        if present(run[3]):
            entry["state"] = run[3]
    elif change := re.fullmatch(
        r"Transition from (\S+) to (\S+) upon event (\S+)", row[3]
    ):
        if present(change[1]):
            entry["from_state"] = change[1]
        if present(change[2]):
            entry["to_state"] = change[2]
        entry["event"] = change[3]
    elif binding := re.fullmatch(
        rf"(.+?) origin (\S+) MAC ({MAC_ADDRESS}) (\S+) (\S+)", row[3]
    ):
        (
            entry["action"],
            entry["origin"],
            entry["mac_address"],
            entry["address_family"],
            entry["address"],
        ) = binding.groups()
    else:
        raise ValueError(f"Unrecognized event: {row[0]}")
    return entry


@register(OS.CISCO_IOSXE, "show device-tracking events")
class ShowDeviceTrackingEventsParser(
    BaseParser[
        ShowDeviceTrackingEventsResult, "ShowDeviceTrackingEventsResultWithNulls"
    ]
):
    """Parse show device-tracking events."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingEventsResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        events = []
        while lines.next_line:
            row = lines.expect(rf"\[([^\]]+)\]\s+SSID ({NUMBER}) (.+)")
            events.append(_event(row))
        return ShowDeviceTrackingEventsResult(events=events)
