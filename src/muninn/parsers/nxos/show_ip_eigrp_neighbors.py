"""Parser for 'show ip eigrp neighbors' command on NX-OS."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._tables import NUMBER, fields, lines, wrapped
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_eigrp_neighbors import (
        ShowIpEigrpNeighborsResultWithNulls,
    )

AsNumber = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]


class EigrpNeighborEntry(TypedDict):
    """Schema for a single EIGRP neighbor entry."""

    peer_handle: int
    interface: str
    hold_time: NotRequired[int | str]
    uptime: NotRequired[str]
    srtt: NotRequired[int | str]
    rto: NotRequired[int | str]
    queue_count: NotRequired[int]
    sequence_number: NotRequired[int]


class EigrpVrfEntry(TypedDict):
    """Neighbors in one VRF of an EIGRP process."""

    neighbors: dict[NeighborAddress, EigrpNeighborEntry]


class EigrpProcessEntry(TypedDict):
    """VRFs reported for a single EIGRP process."""

    vrfs: dict[VrfName, EigrpVrfEntry]


class ShowIpEigrpNeighborsResult(TypedDict):
    """Schema for 'show ip eigrp neighbors' parsed output on NX-OS."""

    processes: dict[AsNumber, EigrpProcessEntry]


_HEADER = "H Address Interface Hold Uptime SRTT RTO Q Seq"
_PROCESS = r"IP(?:v6)?-EIGRP neighbors for process (\S+) VRF (\S+)"
_PEER = rf"(\d+) (\S+) ({INTERFACE_NAME}|[A-Za-z]+[\d/.]+) "
_TIMERS = (
    r"(?P<hold_time>\S+) (?P<uptime>\S+) (?P<srtt>\S+) (?P<rto>\S+) "
    rf"(?P<queue_count>{NUMBER})(?: (?P<sequence_number>{NUMBER}))?",
)
_NUMBERS = {"hold_time", "srtt", "rto", "queue_count", "sequence_number"}


def _rows(output: str) -> Iterator[str]:
    starts = (0, 4, 28, 44, 49, 58, 63, 69, 73)
    if "IPv6-EIGRP neighbors for process " in output:
        starts = (0, 4, 44, 60, 65, 74, 79, 85, 89)
    # A full-width interface can touch the hold timer. Split only a suffix
    # starting at the hold column immediately before a clock value.
    output = re.sub(
        r"(?m)^\d+ +\S+ +\S{16}(?=\d+ +\d+:\d+:\d+ )",
        lambda m: m[0] + " " if m.end() - m.start() == starts[3] else m[0],
        output,
    )
    headings = {_HEADER, "(sec) (ms) Cnt Num"}
    rows = (line for line in lines(output, {_HEADER: starts}) if line not in headings)
    return wrapped(rows, _PEER + _TIMERS[0])


def _neighbor(row: str, vrf: EigrpVrfEntry, *, strict: bool) -> None:
    if peer := re.fullmatch(_PEER + "(.+)", row):
        entry = EigrpNeighborEntry(
            peer_handle=int(peer[1]),
            interface=canonical_interface_name(peer[3], os=OS.CISCO_NXOS),
        )
        if fields(peer[4], _TIMERS, entry, _NUMBERS):
            if strict and peer[2] in vrf["neighbors"]:
                raise ValueError(f"Duplicate EIGRP neighbor: {row}")
            vrf["neighbors"][peer[2]] = entry
            return
    if strict:
        raise ValueError(f"Invalid EIGRP neighbor row: {row}")


@register(
    OS.CISCO_NXOS,
    r"show ip eigrp neighbors vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip eigrp neighbors vrf <vrf>",
)
@register(OS.CISCO_NXOS, "show ip eigrp neighbors")
class ShowIpEigrpNeighborsParser(
    BaseParser["ShowIpEigrpNeighborsResult", "ShowIpEigrpNeighborsResultWithNulls"]
):
    """Parser for 'show ip eigrp neighbors' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.EIGRP,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpNeighborsResult:
        """Parse 'show ip eigrp neighbors' output."""
        processes: dict[str, EigrpProcessEntry] = {}
        # Preserve tolerance of unrelated lines in the released unfiltered table.
        strict = bool(
            re.match(
                r"(?:\S*[#>]\s*)?show ip eigrp neighbors vrf ", output.lstrip(), re.I
            )
        )
        current = None
        for row in _rows(output):
            if header := re.fullmatch(_PROCESS, row):
                process = processes.setdefault(header[1], {"vrfs": {}})
                current = process["vrfs"].setdefault(header[2], {"neighbors": {}})
            elif current is not None:
                _neighbor(row, current, strict=strict)
            elif strict or re.fullmatch(_PEER + _TIMERS[0], row):
                raise ValueError(f"Expected EIGRP process header before {row}")
        return {"processes": processes}
