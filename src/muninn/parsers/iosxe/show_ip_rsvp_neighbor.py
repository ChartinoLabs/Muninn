"""Parse IOS-XE RSVP neighbor timers."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._mpls import PLACEHOLDER, has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_rsvp_neighbor import (
        ShowIpRsvpNeighborResultWithNulls,
    )


class RsvpNeighbor(TypedDict):
    """Encapsulation and elapsed times for one neighbor."""

    encapsulation: NotRequired[str]
    time_since_message_received: NotRequired[str]
    time_since_message_sent: NotRequired[str]


class ShowIpRsvpNeighborResult(TypedDict):
    """RSVP neighbors keyed by IP address."""

    neighbors: dict[NeighborAddress, RsvpNeighbor]


_TIMER = rf"(\d+:\d+:\d+|never|{PLACEHOLDER})"


def _neighbor(line: str, timers: int) -> tuple[str, RsvpNeighbor]:
    row = re.fullmatch(
        rf"({IPV4_ADDRESS})\s+(?:(?!\d+:)(\S+(?: \S+)*?)\s+)?{_TIMER}(?:\s+{_TIMER})?",
        line,
    )
    if not row:
        raise ValueError(f"Invalid RSVP neighbor: {line}")
    received, sent = row[3], row[4]
    # The two timers share one heading. A single timer past the first
    # hh:mm:ss column is the send timer.
    if sent is None and row.start(3) > timers + len("00:00:00"):
        sent, received = received, None
    entry: RsvpNeighbor = {}
    if has_value(row[2]):
        entry["encapsulation"] = row[2]
    if received and has_value(received):
        entry["time_since_message_received"] = received
    if has_value(sent):
        entry["time_since_message_sent"] = sent
    return row[1], entry


@register(OS.CISCO_IOSXE, "show ip rsvp neighbor")
class ShowIpRsvpNeighborParser(
    BaseParser[ShowIpRsvpNeighborResult, "ShowIpRsvpNeighborResultWithNulls"]
):
    """Parse IOS-XE RSVP neighbor timers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowIpRsvpNeighborResult:
        """Separate the two timers from a multiword encapsulation."""
        lines = Lines(command_body(output, cls.command))
        header = lines.expect(r"Neighbor\s+Encapsulation\s+Time since msg rcvd/sent")[0]
        neighbors: dict[str, RsvpNeighbor] = {}
        while lines.rows and not lines.next_line.startswith("* "):
            address, entry = _neighbor(lines.next_line, header.index("Time"))
            if address in neighbors:
                raise ValueError(f"Duplicate RSVP neighbor: {lines.next_line}")
            neighbors[address] = entry
            lines.rows.popleft()
        if lines.take(r"\* Neighbors inactive for more than one hour are not shown\."):
            lines.expect(r'Use the "inactive" keyword to display them\.')
        lines.finish()
        if not neighbors:
            raise ValueError("No RSVP neighbors")
        return {"neighbors": neighbors}
