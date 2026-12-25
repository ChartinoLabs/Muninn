"""Parse NX-OS 'show bfd neighbor detail' output."""

import re
from collections.abc import Iterator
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

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bfd_neighbor_detail import (
        ShowBfdNeighborDetailResultWithNulls,
    )


class BfdNeighborEntry(TypedDict):
    """One BFD session."""

    our_address: str
    marker: NotRequired[str]
    local_discriminator: int
    remote_discriminator: NotRequired[int]
    rh_rs: str
    holddown: NotRequired[int | str]
    holddown_multiplier: int
    state: str
    session_type: NotRequired[str]


class Packet(TypedDict, total=False):
    """Fields in the last BFD packet."""

    version: int
    diagnostic: int
    state_bit: str
    demand_bit: int
    poll_bit: int
    final_bit: int
    multiplier: int
    length: int
    my_discriminator: int
    your_discriminator: int
    min_tx_interval: int
    min_rx_interval: int
    min_echo_interval: int
    authentication_bit: int
    c_bit: int


class IntervalStats(TypedDict, total=False):
    """Packet count and interval measurements."""

    count: int
    min_ms: int
    max_ms: int
    avg_ms: int
    last_ms: int | str


class BfdDetail(BfdNeighborEntry, total=False):
    """Session diagnostics and negotiated timers."""

    session_state: str
    echo_enabled: bool
    echo_interval_ms: int
    session_type_detail: str
    local_diag: int
    demand_mode: int
    poll_bit: int
    authentication: str
    min_tx_interval_us: int
    min_rx_interval_us: int
    multiplier: int
    received_min_rx_interval_us: int
    received_multiplier: int
    holddown_ms: int
    holddown_hits: int
    hello_ms: int
    hello_hits: int
    rx: IntervalStats
    tx: IntervalStats
    registered_protocols: str
    uptime: str
    downtime: str
    last_packet: Packet
    hosting_lc: str
    down_reason: str
    reason_not_hosted: str
    offloaded: str


class BfdVrfDetail(TypedDict):
    """Session details by peer and interface."""

    neighbors: dict[NeighborAddress, dict[LocalInterface, BfdDetail]]


class ShowBfdNeighborDetailResult(TypedDict):
    """Detailed BFD sessions by VRF."""

    vrfs: dict[VrfName, BfdVrfDetail]


_COLUMNS = "OurAddr NeighAddr LD/RD RH/RS Holdown(mult) State Int Vrf Type"
_SESSION = (
    rf"(\*?)({IPV4_ADDRESS}) ({IPV4_ADDRESS}) (\d+)/({NUMBER}) (\S+) "
    rf"(\S+)\((\d+)\) (\S+) ({INTERFACE_NAME}) (\S+)(?: (\S+))?"
)


def _sessions(
    output: str,
) -> Iterator[tuple[str, str, str, BfdNeighborEntry, list[str]]]:
    """Read the common session row and gather any following detail lines."""
    rows = (line for line in lines(output) if line != _COLUMNS)
    for m, details in blocks(wrapped(rows, _SESSION), _SESSION):
        entry = BfdNeighborEntry(
            our_address=m[2],
            local_discriminator=int(m[4]),
            rh_rs=m[6],
            holddown_multiplier=int(m[8]),
            state=m[9],
        )
        if present(m[5]):
            entry["remote_discriminator"] = int(m[5])
        if m[1]:
            entry["marker"] = m[1]
        if present(m[7]):
            entry["holddown"] = number_or_word(m[7])
        if present(m[12]):
            entry["session_type"] = m[12]
        yield (
            m[11],
            m[3],
            canonical_interface_name(m[10], os=OS.CISCO_NXOS),
            entry,
            details,
        )


_DETAILS = (
    r"Session type: (?P<session_type_detail>.+)",
    rf"Local Diag: (?P<local_diag>{NUMBER}), Demand mode: (?P<demand_mode>{NUMBER}), "
    rf"Poll bit: (?P<poll_bit>{NUMBER}), Authentication: (?P<authentication>.+)",
    rf"MinTxInt: (?P<min_tx_interval_us>{NUMBER}) us, MinRxInt: "
    rf"(?P<min_rx_interval_us>{NUMBER}) us, Multiplier: (?P<multiplier>{NUMBER})",
    rf"Received MinRxInt: (?P<received_min_rx_interval_us>{NUMBER}) us, "
    rf"Received Multiplier: (?P<received_multiplier>{NUMBER})",
    rf"Holdown \(hits\): (?P<holddown_ms>{NUMBER}) ms \((?P<holddown_hits>{NUMBER})\), "
    rf"Hello \(hits\): (?P<hello_ms>{NUMBER}) ms \((?P<hello_hits>{NUMBER})\)",
    r"Registered protocols: (?P<registered_protocols>.+)",
    r"Uptime: (?P<uptime>.+)",
    r"Downtime: (?P<downtime>.+)",
    r"Hosting LC: (?P<hosting_lc>\S+), Down reason: (?P<down_reason>.+?), "
    r"Reason not-hosted: (?P<reason_not_hosted>.+?), Offloaded: (?P<offloaded>\S+)",
)
_NUMBERS = {
    "local_diag",
    "demand_mode",
    "poll_bit",
    "min_tx_interval_us",
    "min_rx_interval_us",
    "multiplier",
    "received_min_rx_interval_us",
    "received_multiplier",
    "holddown_ms",
    "holddown_hits",
    "hello_ms",
    "hello_hits",
}
_PACKET = (
    rf"Last packet: Version: (?P<version>{NUMBER}) - "
    rf"Diagnostic: (?P<diagnostic>{NUMBER})",
    rf"State bit: (?P<state_bit>\S+) - Demand bit: (?P<demand_bit>{NUMBER})",
    rf"Poll bit: (?P<poll_bit>{NUMBER}) - Final bit: (?P<final_bit>{NUMBER})",
    rf"Multiplier: (?P<multiplier>{NUMBER}) - Length: (?P<length>{NUMBER})",
    rf"My Discr\.: (?P<my_discriminator>{NUMBER}) - "
    rf"Your Discr\.: (?P<your_discriminator>{NUMBER})",
    rf"Min tx interval: (?P<min_tx_interval>{NUMBER}) "
    rf"- Min rx interval: (?P<min_rx_interval>{NUMBER})",
    rf"Min Echo interval: (?P<min_echo_interval>{NUMBER}) "
    rf"- Authentication bit: (?P<authentication_bit>{NUMBER})",
    rf"C bit : (?P<c_bit>{NUMBER})",
)
_INTERVAL = (
    rf"(?P<direction>Rx|Tx) Count: (?P<count>{NUMBER}), "
    r"(?P=direction) Interval \(ms\) min/max/avg: "
    rf"(?P<min_ms>{NUMBER})/(?P<max_ms>{NUMBER})/(?P<avg_ms>{NUMBER}) "
    r"last: (?P<last_ms>\S+) ms ago"
)


_PACKET_NUMBERS = set(Packet.__annotations__) - {"state_bit"}


def _interval(m: re.Match[str]) -> IntervalStats:
    stats = IntervalStats()
    if present(m["count"]):
        stats["count"] = int(m["count"])
    if present(m["min_ms"]):
        stats["min_ms"] = int(m["min_ms"])
    if present(m["max_ms"]):
        stats["max_ms"] = int(m["max_ms"])
    if present(m["avg_ms"]):
        stats["avg_ms"] = int(m["avg_ms"])
    if present(m["last_ms"]):
        stats["last_ms"] = number_or_word(m["last_ms"])
    return stats


def _detail(summary: BfdNeighborEntry, rows: list[str]) -> BfdDetail:
    entry = BfdDetail(**summary)
    packet = Packet()
    for row in rows:
        if m := re.fullmatch(
            r"Session state is (\S+) and (not )?using "
            rf"echo function(?: with ({NUMBER}) ms interval)?",
            row,
        ):
            if "session_state" in entry:
                raise ValueError(f"Duplicate session state: {row}")
            entry["session_state"] = m[1]
            entry["echo_enabled"] = not m[2]
            if present(m[3]):
                entry["echo_interval_ms"] = int(m[3])
        elif m := re.fullmatch(_INTERVAL, row):
            if m[1].lower() in entry:
                raise ValueError(f"Duplicate interval counters: {row}")
            if m[1] == "Rx":
                entry["rx"] = _interval(m)
            else:
                entry["tx"] = _interval(m)
        elif not fields(row, _DETAILS, entry, _NUMBERS) and not fields(
            row, _PACKET, packet, _PACKET_NUMBERS
        ):
            raise ValueError(f"Invalid BFD detail: {row}")
    if packet:
        entry["last_packet"] = packet
    return entry


@register(OS.CISCO_NXOS, "show bfd neighbor detail")
class ShowBfdNeighborDetailParser(
    BaseParser[ShowBfdNeighborDetailResult, "ShowBfdNeighborDetailResultWithNulls"]
):
    """Parse show bfd neighbor detail on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBfdNeighborDetailResult:
        """Parse the CLI output."""
        vrfs: dict[str, BfdVrfDetail] = {}
        for vrf, address, interface, summary, rows in _sessions(output):
            neighbors = vrfs.setdefault(vrf, {"neighbors": {}})["neighbors"]
            insert(neighbors.setdefault(address, {}), interface, _detail(summary, rows))
        return {"vrfs": vrfs}
