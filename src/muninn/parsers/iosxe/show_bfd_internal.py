"""Parse IOS-XE 'show bfd internal' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER
from ._fields import add, is_placeholder
from ._security import IP_ADDRESS, Lines, table_fields
from .show_bfd_neighbors import BfdNeighbor

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bfd_internal import BfdInternalResultWithNulls


class BfdActivity(TypedDict, total=False):
    """Reported BFD activity and time since the last event."""

    count: int
    min: int
    max: int
    avg: int
    last_ms_ago: int


class WorkloadCredits(TypedDict, total=False):
    """Allocated and maximum workload credits."""

    allocated: int
    max: int


class BfdInternalResult(TypedDict, total=False):
    """Internal BFD counters and sessions by family, neighbor, and interface."""

    cleanup_timer_hits: int
    pseudo_pre_emptive_process: BfdActivity
    interrupt_send: BfdActivity
    workload_credits: WorkloadCredits
    sessions: dict[
        AddressFamily, dict[NeighborAddress, dict[LocalInterface, BfdNeighbor]]
    ]


def _activity(lines: Lines, label: str) -> BfdActivity | None:
    row = lines.take(
        rf"{label} count: ({NUMBER}) min/max/avg: ({NUMBER})/({NUMBER})/({NUMBER}) "
        rf"last: ({NUMBER}) ms ago"
    )
    if not row:
        return None
    keys = ("count", "min", "max", "avg", "last_ms_ago")
    return cast(
        BfdActivity,
        {
            key: int(value)
            for key, value in zip(keys, row.groups(), strict=True)
            if value.isdecimal()
        },
    )


def _session(line: str, header: str) -> tuple[str, str, BfdNeighbor]:
    # A state may contain spaces. Use the heading to locate blank cells.
    fields = re.split(r"\s{2,}", line)
    if len(fields) != 5:
        fields = table_fields(line, header)
    address, ld_rd, rh_rs, state, interface = fields
    if is_placeholder(interface) or len(interface.split()) != 1:
        raise ValueError(f"Missing or invalid BFD interface: {line}")
    entry: BfdNeighbor = {}
    if not is_placeholder(ld_rd):
        if not re.fullmatch(rf"{NUMBER}/{NUMBER}", ld_rd):
            raise ValueError(f"Malformed BFD discriminators: {line}")
        entry["ld_rd"] = ld_rd
    if not is_placeholder(rh_rs):
        entry["rh_rs"] = rh_rs
    if not is_placeholder(state):
        entry["state"] = state
    return address, canonical_interface_name(interface, os=OS.CISCO_IOSXE), entry


def _sessions(lines: Lines) -> dict[str, dict[str, BfdNeighbor]]:
    header = lines.expect(r"NeighAddr\s+LD/RD\s+RH/RS\s+State\s+Int")
    neighbors: dict[str, dict[str, BfdNeighbor]] = {}
    while row := lines.take(rf"{IP_ADDRESS}\s+.+"):
        address, interface, session = _session(row[0], header[0])
        add(neighbors.setdefault(address, {}), interface, session, row[0])
    if not neighbors:
        raise ValueError(f"Missing BFD session: {lines.next_line}")
    return neighbors


@register(OS.CISCO_IOSXE, "show bfd internal")
class ShowBfdInternalParser(
    BaseParser[BfdInternalResult, "BfdInternalResultWithNulls"]
):
    """Parse BFD internal statistics and neighbor tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> BfdInternalResult:
        """Keep process statistics independent of the session table."""
        lines = Lines(output, cls.command)
        result: BfdInternalResult = {}
        if (hits := lines.number(r"Cleanup timer hits: (.+)")) is not None:
            result["cleanup_timer_hits"] = hits
        if (process := _activity(lines, "Pseudo pre-emptive process")) is not None:
            result["pseudo_pre_emptive_process"] = process
        if (send := _activity(lines, "Interrupt send")) is not None:
            result["interrupt_send"] = send
        if row := lines.take(
            rf"Workload credits: ({NUMBER}) allocated, ({NUMBER}) max"
        ):
            credits: WorkloadCredits = {}
            if row[1].isdecimal():
                credits["allocated"] = int(row[1])
            if row[2].isdecimal():
                credits["max"] = int(row[2])
            result["workload_credits"] = credits
        while family := lines.take(r"(\S+) Sessions"):
            add(
                result.setdefault("sessions", {}),
                family[1],
                _sessions(lines),
                family[0],
            )
        lines.finish()
        if not result:
            raise ValueError("No BFD internal data")
        return result
