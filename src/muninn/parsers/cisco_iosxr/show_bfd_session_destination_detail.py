"""Parse IOS-XR show bfd [<afi>] session destination <ip-address> detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._routing_fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bfd_session_destination_detail import (
        ResultWithNulls,
    )

PacketType = Annotated[str, SchemaDoc("BFD packet type, such as `async` or `echo`.")]
Direction = Annotated[str, SchemaDoc("Packet direction, either `Tx` or `Rx`.")]
OwnerName = Annotated[str, SchemaDoc("Name of the client that owns the BFD session.")]
Destination = Annotated[str, SchemaDoc("Destination IP address.")]
NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class Parameters(TypedDict, total=False):
    """BFD control packet parameters."""

    version: int
    desired_tx_interval_ms: int
    required_rx_interval_ms: int
    required_echo_rx_interval_ms: int
    multiplier: int
    diagnostic: str
    my_discriminator: int
    your_discriminator: int
    state: str
    flags: str


class Statistics(TypedDict, total=False):
    """Packet timings with variable time units."""

    intervals: int
    minimum: str
    maximum: str
    average: str
    last_packet_ago: str


class Owner(TypedDict):
    """Desired and adjusted session parameters."""

    desired_interval_ms: int
    desired_multiplier: int
    adjusted_interval_ms: int
    adjusted_multiplier: int


class Session(TypedDict):
    """BFD session details."""

    source: NotRequired[str]
    state: NotRequired[str]
    duration: NotRequired[str]
    times_up: NotRequired[int]
    session_type: NotRequired[str]
    received: NotRequired[Parameters]
    transmitted: NotRequired[Parameters]
    local_async_tx_ms: NotRequired[int]
    remote_async_tx_ms: NotRequired[int]
    desired_echo_tx: NotRequired[str]
    local_echo_tx_ms: NotRequired[int]
    echo_detection_time: NotRequired[str]
    async_detection_time: NotRequired[str]
    statistics: NotRequired[dict[PacketType, dict[Direction, Statistics]]]
    echo_packets: NotRequired[int]
    min_latency_ms: NotRequired[int]
    max_latency_ms: NotRequired[int]
    avg_latency_ms: NotRequired[int]
    owners: NotRequired[dict[OwnerName, Owner]]


class Result(TypedDict):
    """Sessions by destination, interface and location."""

    destinations: dict[Destination, dict[InterfaceName, dict[NodeLocation, Session]]]


_PARAMS = {
    "Version:": (
        r"(?P<version>\d+), desired tx interval: "
        r"(?P<desired_tx_interval_ms>\d+) ms, required rx interval: "
        r"(?P<required_rx_interval_ms>\d+) ms"
    ),
    "Required echo rx interval:": (
        r"(?P<required_echo_rx_interval_ms>\d+) ms, multiplier: "
        r"(?P<multiplier>\d+), diag: (?P<diagnostic>.+)"
    ),
    "My discr:": (
        r"(?P<my_discriminator>\d+), your discr: "
        r"(?P<your_discriminator>\d+), state (?P<state>.+), D/F/P/C/A: "
        r"(?P<flags>\S+)"
    ),
}
_FIELDS = {
    "Src:": r"(?P<source>\S+)",
    "State:": (
        r"(?P<state>.+) for (?P<duration>\S+), number of times UP: "
        r"(?P<times_up>\d+)"
    ),
    "Session type:": r"(?P<session_type>\S+)",
    "Local negotiated async tx interval:": r"(?P<local_async_tx_ms>\d+) ms",
    "Remote negotiated async tx interval:": r"(?P<remote_async_tx_ms>\d+) ms",
    "Desired echo tx interval:": (
        r"(?P<desired_echo_tx>\d+ \w+), local negotiated echo tx "
        r"interval: (?P<local_echo_tx_ms>\d+) ms"
    ),
    "Echo detection time:": (
        r"(?P<echo_detection_time>[^,]+), async detection time: "
        r"(?P<async_detection_time>.+)"
    ),
    "Number of packets:": (
        r"(?P<echo_packets>\d+), min=(?P<min_latency_ms>\d+) ms, "
        r"max=(?P<max_latency_ms>\d+) ms, avg=(?P<avg_latency_ms>\d+) "
        r"ms"
    ),
}
_NUMERIC = {
    "times_up",
    "local_async_tx_ms",
    "remote_async_tx_ms",
    "local_echo_tx_ms",
    "echo_packets",
    "min_latency_ms",
    "max_latency_ms",
    "avg_latency_ms",
}


def _stats(session: Session, lines: list[str]) -> None:
    stats = None
    for line in lines:
        if m := re.fullmatch(r"Intervals between (.+) packets:", line):
            stats = session.setdefault("statistics", {}).setdefault(m[1], {})
        elif line.endswith(":"):
            stats = None
        elif stats is not None and line.startswith(("Tx:", "Rx:")):
            direction, _, values = line.partition(": ")
            entry = stats.setdefault(direction, {})
            if not read_fields(
                entry,
                values,
                {
                    "Number of intervals=": (
                        r"(?P<intervals>\d+), min=(?P<minimum>[^,]+), "
                        r"max=(?P<maximum>[^,]+), avg=(?P<average>.+)"
                    )
                },
                {"intervals"},
            ):
                raise ValueError(line)
        elif stats is not None and (
            m := re.fullmatch(r"Last packet (transmitted|received) (.+) ago", line)
        ):
            direction = "Tx" if m[1] == "transmitted" else "Rx"
            stats.setdefault(direction, {})["last_packet_ago"] = m[2]


def _details(session: Session, lines: list[str]) -> None:
    params = None
    owners = False
    for line in lines:
        if line == "Received parameters:":
            params = session.setdefault("received", {})
        elif line == "Transmitted parameters:":
            params = session.setdefault("transmitted", {})
        elif line.endswith(":"):
            params = None
            owners = line == "Session owner information:"
        elif owners and re.match(r"\S+\s+\d+\s+ms\b", line):
            client, desired, unit, mult, adjusted, adj_unit, adj_mult = line.split()
            if unit != "ms" or adj_unit != "ms" or client in session.get("owners", {}):
                raise ValueError(line)
            session.setdefault("owners", {})[client] = Owner(
                desired_interval_ms=int(desired),
                desired_multiplier=int(mult),
                adjusted_interval_ms=int(adjusted),
                adjusted_multiplier=int(adj_mult),
            )
        elif not read_fields(session, line, _FIELDS, _NUMERIC) and params is not None:
            read_fields(
                params,
                line,
                _PARAMS,
                {
                    "version",
                    "desired_tx_interval_ms",
                    "required_rx_interval_ms",
                    "required_echo_rx_interval_ms",
                    "multiplier",
                    "my_discriminator",
                    "your_discriminator",
                },
            )
    _stats(session, lines)


@register(
    OS.CISCO_IOSXR,
    (
        r"show bfd(?: (?P<afi>ipv6))? session destination "
        r"(?P<ip_address>[\da-f.:]+) detail"
    ),
    doc_template="show bfd [<afi>] session destination <ip-address> detail",
)
class ShowBfdSessionDestinationDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show bfd [<afi>] session destination <ip-address> detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BFD})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(destinations={})
        for block in re.split(r"(?m)^[ \t]*I/f: ", output)[1:]:
            header, *lines = map(str.strip, block.splitlines())
            interface, location = header.split(", Location: ")
            address = next(
                (line[6:] for line in lines if line.startswith("Dest: ")), None
            )
            if not address:
                raise ValueError("Missing BFD destination")
            session: Session = {}
            _details(session, lines)
            sessions = result["destinations"].setdefault(address, {})
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXR)
            locations = sessions.setdefault(name, {})
            if location in locations:
                raise ValueError(header)
            locations[location] = session
        if not result["destinations"]:
            raise ValueError("Missing BFD session")
        return result
