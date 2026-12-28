"""Parse IOS-XE 'show nhrp stats' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, command_body
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nhrp_stats import (
        ShowNhrpStatsResultWithNulls,
    )


SectionName = Annotated[str, SchemaDoc("Statistics heading, including Stats.")]
Direction = Annotated[
    str, SchemaDoc("Event direction code, S for sent or R for received.")
]
EventName = Annotated[str, SchemaDoc("Event name as printed after the direction code.")]


class Event(TypedDict, total=False):
    """One event counter and its bracketed error count."""

    count: int
    errors: int


class Statistics(TypedDict):
    """Event counts grouped by section and direction."""

    sections: dict[SectionName, dict[Direction, dict[EventName, Event]]]


class ShowNhrpStatsResult(TypedDict):
    """A single unnamed table or one table per printed tunnel heading."""

    interfaces: NotRequired[dict[InterfaceName, Statistics]]
    sections: NotRequired[dict[SectionName, dict[Direction, dict[EventName, Event]]]]


_LEGEND = {
    "Codes: T - Transport, O - Overlay, EP - End Point",
    "TP - Tunnel Protection, VA - Virtual Access",
    "[S] - Sent from NHRP, [R] - Received by NHRP",
    "[number] - Error associated with an event",
}
_ECHO = r"show (?:ip(?:v6)? )?nhrp stats(?: tunnel ?\d+)?(?: detail)?"
_SECTION = re.compile(r"([^:\[\]]+ Stats):")
_EVENT = re.compile(rf"\[([^\s\]]+)\]([^:\[\]]+?)\s*:\s*({NUMBER})?\[({NUMBER})?\]")


def _add_events(section: dict[str, dict[str, Event]], line: str) -> None:
    # A row may have two columns. A bad second column invalidates the whole row.
    for column in re.split(r"(?<=\])\s*(?=\[)", line):
        match = _EVENT.fullmatch(column)
        if not match:
            raise ValueError(f"Malformed NHRP counter: {line}")
        direction, name, count, errors = match.groups()
        events = section.setdefault(direction, {})
        name = name.strip()
        if not name or name in events:
            raise ValueError(f"Missing or duplicate NHRP event: {line}")
        event = events[name] = Event()
        if count and count.isdecimal():
            event["count"] = int(count)
        if errors and errors.isdecimal():
            event["errors"] = int(errors)


def _table(lines: list[str]) -> Statistics:
    table = Statistics(sections={})
    sections = table["sections"]
    current = None
    for line in lines:
        if match := _SECTION.fullmatch(line):
            if match[1] in sections:
                raise ValueError(f"Duplicate NHRP section: {line}")
            current = sections[match[1]] = {}
        elif current is not None:
            _add_events(current, line)
        else:
            raise ValueError(f"Expected NHRP statistics heading: {line}")
    if not sections:
        raise ValueError("No NHRP statistics found")
    for name, events in sections.items():
        if not events:
            raise ValueError(f"No counters under {name}:")
    return table


@register(OS.CISCO_IOSXE, "show ipv6 nhrp stats")
@register(
    OS.CISCO_IOSXE,
    r"show ipv6 nhrp stats (?P<tunnel>tunnel ?\d+)",
    doc_template="show ipv6 nhrp stats <tunnel>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nhrp stats (?P<tunnel>tunnel ?\d+) detail",
    doc_template="show nhrp stats <tunnel> detail",
)
@register(OS.CISCO_IOSXE, "show nhrp stats detail")
@register(
    OS.CISCO_IOSXE,
    r"show ip nhrp stats (?P<tunnel>tunnel ?\d+) detail",
    doc_template="show ip nhrp stats <tunnel> detail",
)
@register(OS.CISCO_IOSXE, "show ip nhrp stats detail")
@register(
    OS.CISCO_IOSXE,
    r"show ip nhrp stats (?P<tunnel>tunnel ?\d+)",
    doc_template="show ip nhrp stats <tunnel>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nhrp stats (?P<tunnel>tunnel ?\d+)",
    doc_template="show nhrp stats <tunnel>",
)
@register(OS.CISCO_IOSXE, "show ip nhrp stats")
@register(OS.CISCO_IOSXE, "show nhrp stats")
class ShowNhrpStatsParser(
    BaseParser[ShowNhrpStatsResult, "ShowNhrpStatsResultWithNulls"]
):
    """Parse NHRP statistics and detailed event counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowNhrpStatsResult:
        """Keep the unscoped layout when the CLI omits the tunnel heading."""
        output = command_body(output, _ECHO)
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        while lines and " ".join(lines[0].split()) in _LEGEND:
            lines.pop(0)

        starts = [
            i for i, line in enumerate(lines) if INTERFACE_NAME_RE.fullmatch(line)
        ]
        if not starts or starts[0] != 0:
            return ShowNhrpStatsResult(sections=_table(lines)["sections"])
        interfaces: dict[str, Statistics] = {}
        for start, end in zip(starts, [*starts[1:], len(lines)], strict=True):
            interface = canonical_interface_name(lines[start], os=OS.CISCO_IOSXE)
            if interface in interfaces:
                raise ValueError(f"Duplicate NHRP interface: {lines[start]}")
            interfaces[interface] = _table(lines[start + 1 : end])
        return ShowNhrpStatsResult(interfaces=interfaces)
