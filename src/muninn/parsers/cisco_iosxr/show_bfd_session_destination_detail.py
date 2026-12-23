"""Parse IOS-XR show bfd [<afi>] session destination <ip-address> detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, NodeLocation, SchemaDoc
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
    min_latency_ms: NotRequired[float]
    max_latency_ms: NotRequired[float]
    avg_latency_ms: NotRequired[float]
    owners: NotRequired[dict[OwnerName, Owner]]


class Result(TypedDict):
    """Sessions by destination, interface and location."""

    destinations: dict[Destination, dict[InterfaceName, dict[NodeLocation, Session]]]


_TIME = r"\d+ (?:us|ms|s)"
_OWNER = re.compile(rf"(\S+)\s+({_TIME})\s+(\d+)\s+({_TIME})\s+(\d+)")
_PARAMS = {
    "Version:": (
        r"(?P<version>\d+), desired tx interval: "
        rf"(?P<desired_tx_interval_ms>{_TIME}), required rx interval: "
        rf"(?P<required_rx_interval_ms>{_TIME})"
    ),
    "Required echo rx interval:": (
        rf"(?P<required_echo_rx_interval_ms>{_TIME}), multiplier: "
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
    "Local negotiated async tx interval:": rf"(?P<local_async_tx_ms>{_TIME})",
    "Remote negotiated async tx interval:": rf"(?P<remote_async_tx_ms>{_TIME})",
    "Desired echo tx interval:": (
        r"(?P<desired_echo_tx>\d+ \w+), local negotiated echo tx "
        rf"interval: (?P<local_echo_tx_ms>{_TIME})"
    ),
    "Echo detection time:": (
        r"(?P<echo_detection_time>[^,]+), async detection time: "
        r"(?P<async_detection_time>.+)"
    ),
    "Number of packets:": (
        rf"(?P<echo_packets>\d+), min=(?P<min_latency_ms>{_TIME}), "
        rf"max=(?P<max_latency_ms>{_TIME}), avg=(?P<avg_latency_ms>{_TIME})"
    ),
}
_NUMERIC = {"times_up", "echo_packets"}


def _milliseconds(value: str) -> int | float:
    """Convert a printed time, such as ``2 s`` or ``1105 us``."""
    number, unit = value.split()
    if unit == "us":
        return int(number) / 1000
    return int(number) * (1000 if unit == "s" else 1)


def _convert_times(target: object) -> None:
    """Convert the times just read into millisecond fields."""
    values = cast(dict[str, object], target)
    for key, value in values.items():
        if key.endswith("_ms") and isinstance(value, str):
            values[key] = _milliseconds(value)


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


def _owner(session: Session, line: str) -> None:
    owners = session.setdefault("owners", {})
    match = _OWNER.fullmatch(line)
    if not match or match[1] in owners:
        raise ValueError(f"Invalid BFD session owner: {line}")
    owners[match[1]] = Owner(
        desired_interval_ms=int(_milliseconds(match[2])),
        desired_multiplier=int(match[3]),
        adjusted_interval_ms=int(_milliseconds(match[4])),
        adjusted_multiplier=int(match[5]),
    )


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
        elif owners and re.match(r"\S+\s+\d", line):
            _owner(session, line)
        elif not read_fields(session, line, _FIELDS, _NUMERIC) and params is not None:
            read_fields(
                params,
                line,
                _PARAMS,
                {
                    "version",
                    "multiplier",
                    "my_discriminator",
                    "your_discriminator",
                },
            )
            _convert_times(params)
    _convert_times(session)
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
