"""OSPF adjacency rows shared by neighbor and link details."""

import re
from typing import NotRequired, TypedDict, cast

from muninn.patterns import IPV4_ADDRESS

from ._routing import fields, present

NEIGHBOR = re.compile(rf"Neighbor ({IPV4_ADDRESS}), interface address (\S+)")
LOCATION = re.compile(r"Process ID (\S+) VRF (\S+), in area (\S+) via interface (\S+)")


class Adjacency(TypedDict, total=False):
    """OSPF adjacency state, packet options, and timers."""

    state: str
    state_changes: int
    last_change: str
    hello_options: str
    dbd_options: str
    last_non_hello_packet_received: str
    dead_timer_due: str


class Neighbor(Adjacency):
    """OSPFv2 or OSPFv3 neighbor details."""

    address: NotRequired[str]
    area: NotRequired[str]
    priority: NotRequired[int]
    neighbor_interface_id: NotRequired[int]
    dr: NotRequired[str]
    bdr: NotRequired[str]
    dbd_role: NotRequired[str]
    dbd_sequence: NotRequired[str]
    dbd_status: NotRequired[str]
    dbd_rxmit_timer_due: NotRequired[str]


_ADJACENCY = (
    r"State is (?P<state>[^,]+), (?P<state_changes>\S+) state changes, "
    r"last change (?P<last_change>\S+)",
    r"Hello options (?P<hello_options>\S+), dbd options (?P<dbd_options>\S+)",
    r"Last non-hello packet received (?P<last_non_hello_packet_received>\S+)",
    r"Dead timer due in (?P<dead_timer_due>\S+)",
)
_NEIGHBOR = (
    *_ADJACENCY,
    r"Neighbor priority is (?P<priority>[^, ]+)"
    r"(?:, Neighbor interface ID (?P<neighbor_interface_id>\S+))?",
    r"DR is (?P<dr>\S+) BDR is (?P<bdr>\S+)",
    r"We are (?P<dbd_role>\S+) in DBD exchange, seqnr (?P<dbd_sequence>\S+)\s*, "
    r"(?P<dbd_status>.+)",
    r"DBD rxmit timer due in (?P<dbd_rxmit_timer_due>\S+)",
)


def adjacency(lines: list[str]) -> Adjacency:
    """Parse the adjacency information on a virtual link."""
    return cast(Adjacency, fields(lines, _ADJACENCY, state_changes=int))


def neighbor(header: re.Match[str], lines: list[str]) -> tuple[re.Match[str], Neighbor]:
    """Return the neighbor location and detail rows."""
    # Rejoin a wrapped name only when it completes a sham link identifier.
    if len(lines) > 1 and re.search(
        rf"via interface SL\d+(?:-{IPV4_ADDRESS}){{3}}$", lines[0] + lines[1]
    ):
        lines[0] += lines.pop(1)
    if not lines or not (location := LOCATION.fullmatch(lines[0])):
        raise ValueError(f"Missing location for {header[0]}: {lines[:1]}")
    entry = fields(
        lines[1:], _NEIGHBOR, state_changes=int, priority=int, neighbor_interface_id=int
    )
    if present(header[2]):
        entry["address"] = header[2]
    if present(location[3]):
        entry["area"] = location[3]
    return location, cast(Neighbor, entry)
