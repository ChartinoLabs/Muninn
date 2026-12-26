"""Parse IOS-XE 'show mrp ring <ring> statistics all' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._columns import NUMBER
from ._security import Lines
from ._timing import Fields, add, interface, present, read_field
from .show_mrp_ring import RingId, RingPortId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mrp_ring_statistics_all import (
        ShowMrpRingStatisticsAllResultWithNulls,
    )


EventName = Annotated[str, SchemaDoc("MRP auto manager event name.")]


class PortStatistics(TypedDict):
    """Interface and counters for a numbered ring port."""

    interface: str
    beacon_rx: NotRequired[int]
    beacon_tx: NotRequired[int]
    beacon_drop: NotRequired[int]
    nack_rx: NotRequired[int]
    nack_tx: NotRequired[int]
    nack_drop: NotRequired[int]
    propagate_rx: NotRequired[int]
    propagate_tx: NotRequired[int]
    propagate_drop: NotRequired[int]


class RingStatistics(TypedDict, total=False):
    """Beacon, node event, and packet statistics for a ring."""

    ring_state: str
    beacon_interval: int
    ports: dict[RingPortId, PortStatistics]
    auto_manager_events: dict[EventName, int]
    transmission_interfaces: list[InterfaceName]
    receive_interfaces: list[InterfaceName]


class ShowMrpRingStatisticsAllResult(TypedDict):
    """MRP statistics by ring number."""

    rings: dict[RingId, RingStatistics]


_COUNTERS: Fields = {
    f"{packet} {action}": (f"{packet}_{action}".lower(), int)
    for packet in ("Beacon", "NAck", "Propagate")
    for action in ("RX", "TX", "Drop")
}


def _port(rows: Lines, name: str) -> PortStatistics:
    entry: dict[str, object] = {"interface": interface(name)}
    while rows.next_line.partition(":")[0].strip() in _COUNTERS:
        read_field(entry, _COUNTERS, rows.rows.popleft())
    return cast(PortStatistics, entry)


def _events(rows: Lines) -> dict[str, int]:
    rows.expect(r"MRP Auto Manager stats: Events -+")
    events: dict[str, int] = {}
    while not rows.take(SEPARATOR_DASH):
        event = rows.expect(rf"(\S+)\s*=\s*({NUMBER})")
        if present(event[2]):
            add(events, event[1], int(event[2]), event[0])
    return events


def _packet_interfaces(rows: Lines, direction: str) -> list[str]:
    # The packet sections identify the ports but print no packet rows.
    names: list[str] = []
    while port := rows.take(rf"Port ({INTERFACE_NAME}) {direction} statistics:"):
        name = interface(port[1])
        if name in names:
            raise ValueError(f"Duplicate statistics port: {port[0]}")
        names.append(name)
    return names


def _ring(rows: Lines, ring: str) -> RingStatistics:
    entry = RingStatistics()
    if state := rows.value(r"Ring state\s*:\s*(.+)"):
        entry["ring_state"] = state
    if (interval := rows.number(r"Beacon Interval:\s*(.+)")) is not None:
        entry["beacon_interval"] = interval
    while port := rows.take(rf"Port-(\d+) ({INTERFACE_NAME}) statistics:"):
        add(entry.setdefault("ports", {}), port[1], _port(rows, port[2]), port[0])
    if rows.take(rf"MRP Node event Statistics for Ring {ring}\s*:"):
        entry["auto_manager_events"] = _events(rows)
    if rows.take(rf"MRP event Statistics for Ring {ring}\s*:"):
        if rows.take(r"\[transmission statistics for each packet type\]"):
            entry["transmission_interfaces"] = _packet_interfaces(rows, "transmission")
        if rows.take(r"\[receiving statistics for each packet type\]"):
            entry["receive_interfaces"] = _packet_interfaces(rows, "receive")
        rows.expect(SEPARATOR_DASH)
    rows.finish()
    if not entry:
        raise ValueError(f"Missing MRP statistics for ring {ring}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show mrp ring (?P<ring>\d+) statistics all",
    doc_template="show mrp ring <ring> statistics all",
)
class ShowMrpRingStatisticsAllParser(
    BaseParser[
        ShowMrpRingStatisticsAllResult, "ShowMrpRingStatisticsAllResultWithNulls"
    ]
):
    """Parse show mrp ring <ring> statistics all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMrpRingStatisticsAllResult:
        """Read the CLI output."""
        rows = Lines(output, r"show mrp ring \d+ statistics all")
        header = rows.expect(r"MRP Ring (\d+) Beacon statistics")
        return {"rings": {header[1]: _ring(rows, header[1])}}
