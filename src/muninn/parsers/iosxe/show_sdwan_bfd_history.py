"""Parser for 'show sdwan bfd history' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._sdwan import read_cells, read_heading, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_bfd_history import (
        ShowSdwanBfdHistoryResultWithNulls,
    )


class BfdEvent(TypedDict):
    """A BFD state change and the associated packet counts."""

    system_ip: str
    site_id: NotRequired[int]
    color: NotRequired[str]
    state: NotRequired[str]
    destination_public_ip: NotRequired[str]
    destination_public_port: NotRequired[int]
    encapsulation: NotRequired[str]
    time: str
    rx_pkts: NotRequired[int]
    tx_pkts: NotRequired[int]
    del_flag: NotRequired[int]


class ShowSdwanBfdHistoryResult(TypedDict):
    """BFD history in printed order, including repeated events."""

    history: list[BfdEvent]


_EVENT = (
    rf"({IPV4_ADDRESS})\s+(?P<details>.+?)\s+"
    r"(\d+/\d+/\d+\s+\d+:\d+:\d+)(?:\s+(?P<cells>.+))?"
)
_FIELDS = {
    "site_id": "number",
    "color": "token",
    "state": "token",
    "destination_public_ip": "ip",
    "destination_public_port": "number",
    "encapsulation": "token",
}
_COUNTERS = {"rx_pkts": "number", "tx_pkts": "number", "del_flag": "number"}
_HEADING = (
    "DST PUBLIC DST PUBLIC RX TX",
    "SYSTEM IP SITE ID COLOR STATE IP PORT ENCAP TIME PKTS PKTS DEL",
)


@register(OS.CISCO_IOSXE, "show sdwan bfd history")
class ShowSdwanBfdHistoryParser(
    BaseParser[ShowSdwanBfdHistoryResult, "ShowSdwanBfdHistoryResultWithNulls"]
):
    """Read bfd history output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanBfdHistoryResult:
        """Parse bfd history records."""
        rows = read_rows(output, "sdwan bfd history")
        heading = read_heading(rows, *_HEADING)
        events: list[BfdEvent] = []
        while rows:
            if rows[0].startswith("DST "):
                heading = read_heading(rows, *_HEADING)
            row = read_row(rows, _EVENT)
            details = heading.partition("TIME")[0].rstrip()
            event = cast(BfdEvent, read_cells(row, details, _FIELDS, "details"))
            event.update(system_ip=row[1], time=row[3])
            if row["cells"]:
                event.update(cast(BfdEvent, read_cells(row, heading, _COUNTERS)))
            events.append(event)
        return ShowSdwanBfdHistoryResult(history=events)
