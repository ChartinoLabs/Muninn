"""Parse NX-OS 'show ip eigrp neighbors detail' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import (
    NUMBER,
    blocks,
    fields,
    insert,
    lines,
    number_or_word,
    present,
    wrapped,
)
from .show_ip_eigrp_neighbors import AsNumber

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_eigrp_neighbors_detail import (
        ShowIpEigrpNeighborsDetailResultWithNulls,
    )


class EigrpNeighbor(TypedDict):
    """EIGRP peer timers, counters, and optional detail line."""

    peer_handle: int
    hold_time_seconds: NotRequired[int | str]
    uptime: NotRequired[str]
    srtt_ms: NotRequired[int | str]
    rto: NotRequired[int | str]
    queue_count: NotRequired[int]
    sequence_number: NotRequired[int]
    version: NotRequired[str]
    retransmissions: NotRequired[int]
    retries: NotRequired[int]
    bfd_state: NotRequired[str]
    prefixes: NotRequired[int]


class EigrpVrf(TypedDict):
    """Peers by address and local interface."""

    neighbors: dict[NeighborAddress, dict[LocalInterface, EigrpNeighbor]]


class EigrpProcess(TypedDict):
    """VRFs within a process."""

    vrfs: dict[VrfName, EigrpVrf]


class ShowIpEigrpNeighborsDetailResult(TypedDict):
    """EIGRP peers by process."""

    processes: dict[AsNumber, EigrpProcess]


_HEADER = "H Address Interface Hold Uptime SRTT RTO Q Seq"
# IPv6 reserves sixteen extra characters for the address column.
_COLUMNS = {
    _HEADER: (0, 4, 28, 44, 49, 58, 63, 69, 73),
}
_PEER = (
    rf"(?P<peer_handle>\d+) (?P<address>{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+) "
    rf"(?P<interface>{INTERFACE_NAME}) "
    r"(?P<hold_time_seconds>\S+) (?P<uptime>\S+) (?P<srtt_ms>\S+) "
    rf"(?P<rto>\S+) (?P<queue_count>{NUMBER})(?: (?P<sequence_number>{NUMBER}))?"
)
_DETAIL = (
    rf"Version (?P<version>\S+), Retrans: (?P<retransmissions>{NUMBER}), "
    rf"Retries: (?P<retries>{NUMBER}), BFD state: (?P<bfd_state>[^,]+)"
    rf"(?:, Prefixes: (?P<prefixes>{NUMBER}))?",
)


def _neighbors(rows: list[str]) -> EigrpVrf:
    vrf = EigrpVrf(neighbors={})
    headings = {_HEADER, "(sec) (ms) Cnt Num"}
    for peer, details in blocks(
        wrapped((r for r in rows if r not in headings), _PEER), _PEER
    ):
        entry = EigrpNeighbor(peer_handle=int(peer["peer_handle"]))
        if present(peer["queue_count"]):
            entry["queue_count"] = int(peer["queue_count"])
        if present(peer["sequence_number"]):
            entry["sequence_number"] = int(peer["sequence_number"])
        if present(peer["hold_time_seconds"]):
            entry["hold_time_seconds"] = number_or_word(peer["hold_time_seconds"])
        if present(peer["uptime"]):
            entry["uptime"] = peer["uptime"]
        if present(peer["srtt_ms"]):
            entry["srtt_ms"] = number_or_word(peer["srtt_ms"])
        if present(peer["rto"]):
            entry["rto"] = number_or_word(peer["rto"])
        for line in details:
            if not fields(
                line, _DETAIL, entry, {"retransmissions", "retries", "prefixes"}
            ):
                raise ValueError(f"Invalid neighbor detail: {line}")
        interface = canonical_interface_name(peer["interface"], os=OS.CISCO_NXOS)
        insert(vrf["neighbors"].setdefault(peer["address"], {}), interface, entry)
    return vrf


@register(
    OS.CISCO_NXOS,
    r"show ip eigrp neighbors detail vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip eigrp neighbors detail vrf <vrf>",
)
@register(OS.CISCO_NXOS, "show ipv6 eigrp neighbors detail vrf all")
class ShowIpEigrpNeighborsDetailParser(
    BaseParser[
        ShowIpEigrpNeighborsDetailResult, "ShowIpEigrpNeighborsDetailResultWithNulls"
    ]
):
    """Parse show ip eigrp neighbors detail on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.EIGRP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpNeighborsDetailResult:
        """Parse the CLI output."""
        processes: dict[str, EigrpProcess] = {}
        columns = _COLUMNS
        if "IPv6-EIGRP neighbors for process " in output:
            columns = {_HEADER: (0, 4, 44, 60, 65, 74, 79, 85, 89)}
        for header, rows in blocks(
            lines(output, columns),
            r"IP(?:v6)?-EIGRP neighbors for process (\S+) VRF (\S+)",
        ):
            vrfs = processes.setdefault(header[1], {"vrfs": {}})["vrfs"]
            insert(vrfs, header[2], _neighbors(rows))
        return {"processes": processes}
