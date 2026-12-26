"""Parser for Junos 'show rsvp neighbor' output."""

import re
from bisect import bisect_right
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import (
    insert,
    junos_lines,
    read_fields,
    store_fields,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_rsvp_neighbor import (
        ShowRsvpNeighborResultWithNulls,
    )


class RsvpNeighborEntry(TypedDict, total=False):
    """Neighbor counters, hello exchange, and optional restart features."""

    address: str
    interface: str
    status: str
    neighbor_type: str
    idle_seconds: int | str
    up_count: int
    down_count: int
    last_changed_time: str
    hello_interval_seconds: int
    hello_sent: int
    hello_received: int
    messages_received: int
    remote_instance: str
    local_instance: str
    refresh_reduction: str
    remote_end: str
    ack_extension: str
    enhanced_frr: str
    total_lsps: int
    phop: int
    pphop: int
    nhop: int
    nnhop: int


class ShowRsvpNeighborResult(TypedDict):
    """Learned count and neighbors by address."""

    learned: NotRequired[int]
    neighbors: dict[NeighborAddress, RsvpNeighborEntry]


_TABLE = "Address Idle Up/Dn LastChange HelloInt HelloTx/Rx MsgRcvd"
_SUMMARY = re.compile(
    rf"(?P<address>{IPV4_ADDRESS})\s+(?P<idle_seconds>\S+)\s+"
    r"(?P<up_count>(?i:N/A)|[^/\s]+)/(?P<down_count>\S+)\s+"
    r"(?P<last_changed_time>\S+)\s+"
    r"(?P<hello_interval_seconds>\S+)\s+"
    r"(?P<hello_sent>(?i:N/A)|[^/\s]+)/(?P<hello_received>\S+)"
    r"(?:\s+(?P<messages_received>\S+))?"
)
_HEADER = re.compile(
    rf"Address:\s+(?P<address>{IPV4_ADDRESS})(?: via:\s+(?P<interface>\S+))? "
    r"status:\s+(?P<status>.+?)(?: \((?P<neighbor_type>.+)\))?"
)
_DETAILS = (
    re.compile(
        r"Last changed time: (?P<last_changed_time>\S+), Idle: "
        r"(?P<idle_seconds>\S+) sec, "
        r"Up cnt: (?P<up_count>\S+), Down cnt: (?P<down_count>\S+)"
    ),
    re.compile(r"Message received: (?P<messages_received>\S+)"),
    re.compile(
        r"Hello: sent (?P<hello_sent>\S+), received: (?P<hello_received>\S+), "
        r"interval: (?P<hello_interval_seconds>\S+) sec"
    ),
    re.compile(
        r"Remote instance: (?P<remote_instance>\S+), Local instance: "
        r"(?P<local_instance>\S+)"
    ),
    re.compile(r"Refresh reduction:\s+(?P<refresh_reduction>.+)"),
    re.compile(
        r"Remote end: (?P<remote_end>.+?), Ack-extension: (?P<ack_extension>.+)"
    ),
    re.compile(r"Enhanced FRR: (?P<enhanced_frr>.+)"),
    re.compile(
        r"LSPs \(total (?P<total_lsps>\S+)\): Phop (?P<phop>\S+), PPhop "
        r"(?P<pphop>\S+), "
        r"Nhop (?P<nhop>\S+), NNhop (?P<nnhop>\S+)"
    ),
)


def _summary(line: str, heading: str) -> re.Match[str] | None:
    if not re.match(rf"{IPV4_ADDRESS}\s", line):
        return None
    parts = line.split()
    if heading and 1 < len(parts) < 7:
        # Idle and LastChange are right aligned. MsgRcvd starts one space
        # before its heading in the compact rows.
        starts = [heading.index(key) for key in heading.split()[2:]]
        starts[-1] -= 1
        cells = [""] * 6
        for token in re.compile(r"\S+").finditer(line, len(parts[0])):
            index = bisect_right(starts, token.start())
            if cells[index]:
                raise ValueError(f"Invalid RSVP neighbor: {line}")
            cells[index] = token[0]
        parts = [parts[0], *(cell or "-" for cell in cells)]
    for index in (2, 5):
        if index < len(parts) and not populated(parts[index]):
            parts[index] = "-/-"
    return _SUMMARY.fullmatch(" ".join(parts))


@register(OS.JUNIPER_JUNOS, "show rsvp neighbor detail")
@register(OS.JUNIPER_JUNOS, "show rsvp neighbor")
class ShowRsvpNeighborParser(
    BaseParser[ShowRsvpNeighborResult, "ShowRsvpNeighborResultWithNulls"]
):
    """Parse Junos 'show rsvp neighbor' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowRsvpNeighborResult:
        """Read compact rows or per-neighbor blocks under the learned count."""
        lines = junos_lines(output, r"show rsvp neighbor(?: detail)?")
        if not lines or not (
            count := re.fullmatch(r"RSVP neighbor: (?P<learned>\S+) learned", lines[0])
        ):
            raise ValueError(f"Missing RSVP neighbor count: {lines[:1]}")
        neighbors: dict[str, RsvpNeighborEntry] = {}
        entry: dict[str, object] | None = None
        heading = ""
        for line in lines[1:]:
            if " ".join(line.split()) == _TABLE:
                heading = line
                continue
            if header := _HEADER.fullmatch(line) or _summary(line, heading):
                entry = {}
                store_fields(entry, header, RsvpNeighborEntry)
                insert(
                    neighbors, header["address"], cast(RsvpNeighborEntry, entry), line
                )
            elif entry is not None:
                read_fields(entry, line, _DETAILS, RsvpNeighborEntry)
            else:
                raise ValueError(f"Invalid RSVP neighbor: {line}")
        result = ShowRsvpNeighborResult(neighbors=neighbors)
        store_fields(cast(dict[str, object], result), count, ShowRsvpNeighborResult)
        if not neighbors and result.get("learned") != 0:
            raise ValueError("Missing RSVP neighbors")
        return result
