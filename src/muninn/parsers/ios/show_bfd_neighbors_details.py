"""Parser for 'show bfd neighbors details' command on IOS and IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    IPV4_ADDRESS,
)
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_bfd_neighbors_details import (
        ShowBfdNeighborsDetailsResultWithNulls,
    )


class BfdTimers(TypedDict, total=False):
    """BFD timer negotiated values."""

    tx_interval_us: int
    rx_interval_us: int
    multiplier: int


class IntervalStats(TypedDict):
    """Packet intervals in milliseconds."""

    min_ms: int
    max_ms: int
    avg_ms: int
    last_ms: NotRequired[int]


class LastPacket(TypedDict):
    """Values in the last received BFD packet."""

    version: int
    diagnostic: int
    state_bit: NotRequired[str]
    i_hear_you_bit: NotRequired[int]
    demand_bit: int
    poll_bit: int
    final_bit: int
    c_bit: NotRequired[int]
    multiplier: int
    length: int
    my_discriminator: int
    your_discriminator: int
    min_tx_interval_us: int
    min_rx_interval_us: int
    min_echo_interval_us: int


class BfdSessionEntry(TypedDict):
    """Schema for a single BFD session on an interface."""

    local_address: NotRequired[str]
    neighbor_address: str
    interface: str
    state: str
    address_family: NotRequired[str]
    summary_state: NotRequired[str]
    holdown: NotRequired[int]
    holdown_multiplier: NotRequired[int]
    echo_enabled: NotRequired[bool]
    session_host: NotRequired[str]
    handle: NotRequired[int]
    local_diag: NotRequired[int]
    demand_mode: NotRequired[int]
    poll_bit: NotRequired[int]
    received_min_rx_interval_us: NotRequired[int]
    received_multiplier: NotRequired[int]
    holddown_hits: NotRequired[int]
    hello: NotRequired[int]
    hello_hits: NotRequired[int]
    rx_interval: NotRequired[IntervalStats]
    tx_interval: NotRequired[IntervalStats]
    echo_rx_count: NotRequired[int]
    echo_tx_count: NotRequired[int]
    echo_rx_interval: NotRequired[IntervalStats]
    echo_tx_interval: NotRequired[IntervalStats]
    elapsed_time_watermarks: NotRequired[list[int]]
    elapsed_time_last: NotRequired[int]
    last_packet: NotRequired[LastPacket]
    session_type: NotRequired[str]
    ld_rd: NotRequired[str]
    rh_rs: NotRequired[str]
    holddown_ms: NotRequired[int]
    timers: NotRequired[BfdTimers]
    registered_protocols: NotRequired[list[str]]
    uptime: NotRequired[str]
    last_packet_received_ms: NotRequired[int]
    rx_count: NotRequired[int]
    tx_count: NotRequired[int]
    round_trip_timer_ms: NotRequired[int]
    echo_tx_interval_ms: NotRequired[int]


class ShowBfdNeighborsDetailsResult(TypedDict):
    """Schema for 'show bfd neighbors details' parsed output.

    Keyed by neighbor address, then by interface name.
    """

    neighbors: dict[NeighborAddress, dict[LocalInterface, BfdSessionEntry]]


_SUMMARY = re.compile(
    rf"(?:(?P<local>{IPV4_ADDRESS})\s+)?"
    rf"(?P<neighbor>{IPV4_ADDRESS}|[A-Fa-f0-9]+:[A-Fa-f0-9:]+)\s+"
    r"(?P<ld_rd>\d+/\d+)\s+(?P<rh_rs>\S+)\s+"
    r"(?:(?P<hold>\d+)\s+\((?P<mult>\d+)\s*\)\s+)?"
    r"(?P<state>\S+)\s+(?P<interface>\S+)"
)
_STATE = re.compile(
    r"Session state is (\S+) and (not )?using echo function"
    r"(?: with (\d+) ms interval)?\.?"
)
_INTERVAL = re.compile(
    r"((?:Echo )?(?:Rx|Tx)) Count: (\d+), \1 Interval \(ms\) min/max/avg: "
    r"(\d+)/(\d+)/(\d+)(?: last: (\d+) ms ago)?"
)
_TIMERS = (
    (re.compile(r"\bMinTxInt:\s*(\d+)"), "tx_interval_us"),
    (re.compile(r"\bMinRxInt:\s*(\d+)"), "rx_interval_us"),
    (re.compile(r"\bMultiplier:\s*(\d+)"), "multiplier"),
)
_WATERMARKS = re.compile(r"Elapsed time watermarks: (\d+) (\d+) \(last: (\d+)\)")
_NUMERIC_FIELDS = (
    (re.compile(r"Handle: (\d+)"), ("handle",)),
    (
        re.compile(r"Local Diag: (\d+), Demand mode: (\d+), Poll bit: (\d+)"),
        ("local_diag", "demand_mode", "poll_bit"),
    ),
    (
        re.compile(r"Received MinRxInt: (\d+), Received Multiplier: (\d+)"),
        ("received_min_rx_interval_us", "received_multiplier"),
    ),
    (
        re.compile(
            r"Holdd?own \(hits\): (\d+)\((\d+)\), Hello \(hits\): (\d+)\((\d+)\)"
        ),
        ("holddown_ms", "holddown_hits", "hello", "hello_hits"),
    ),
    (re.compile(r"Round trip timer:\s*(\d+)"), ("round_trip_timer_ms",)),
    (
        re.compile(r"Last packet received:\s*(\d+)\s*ms ago"),
        ("last_packet_received_ms",),
    ),
)
_PACKET = re.compile(
    r"Last packet: Version: (?P<version>\d+) - Diagnostic: (?P<diagnostic>\d+) "
    r"(?:State bit: (?P<state>\S+)|I Hear You bit: (?P<hear>\d+))"
    r" - Demand bit: (?P<demand_bit>\d+) "
    r"Poll bit: (?P<poll_bit>\d+) - Final bit: (?P<final_bit>\d+)"
    r" (?:C bit: (?P<c_bit>\d+) )?"
    r"Multiplier: (?P<multiplier>\d+) - Length: (?P<length>\d+) "
    r"My Discr\.: (?P<my_discriminator>\d+) "
    r"- Your Discr\.: (?P<your_discriminator>\d+) "
    r"Min tx interval: (?P<min_tx_interval_us>\d+) "
    r"- Min rx interval: (?P<min_rx_interval_us>\d+)"
    r" Min Echo interval: (?P<min_echo_interval_us>\d+)"
)


def _parse_packet(lines: list[str]) -> LastPacket:
    packet_lines = (
        line
        for line in lines
        if line.startswith(
            (
                "Last packet:",
                "State bit:",
                "I Hear You bit:",
                "Poll bit:",
                "C bit:",
                "Multiplier:",
                "My Discr.:",
                "Min tx interval:",
                "Min Echo interval:",
            )
        )
    )
    match = _PACKET.fullmatch(" ".join(" ".join(packet_lines).split()))
    if not match:
        msg = "Invalid BFD last packet"
        raise ValueError(msg)
    packet = LastPacket(
        version=int(match["version"]),
        diagnostic=int(match["diagnostic"]),
        demand_bit=int(match["demand_bit"]),
        poll_bit=int(match["poll_bit"]),
        final_bit=int(match["final_bit"]),
        multiplier=int(match["multiplier"]),
        length=int(match["length"]),
        my_discriminator=int(match["my_discriminator"]),
        your_discriminator=int(match["your_discriminator"]),
        min_tx_interval_us=int(match["min_tx_interval_us"]),
        min_rx_interval_us=int(match["min_rx_interval_us"]),
        min_echo_interval_us=int(match["min_echo_interval_us"]),
    )
    if match["state"] is not None:
        packet["state_bit"] = match["state"]
    else:
        packet["i_hear_you_bit"] = int(match["hear"])
    if match["c_bit"] is not None:
        packet["c_bit"] = int(match["c_bit"])
    return packet


def _parse_timers(line: str, entry: dict) -> None:
    if "last_packet" in entry and line.startswith("Multiplier:"):
        return
    if line.startswith(("MinTxInt:", "MinRxInt:", "Multiplier:")):
        # Keep the raw MinTxInt and MinRxInt values under the legacy IOS keys.
        for pattern, name in _TIMERS:
            if m := pattern.search(line):
                timers = entry.setdefault("timers", {})
                timers[name] = int(m[1])


def _parse_counter(line: str, entry: dict) -> None:
    if m := _INTERVAL.fullmatch(line):
        direction = m[1].lower().replace(" ", "_")
        entry[direction + "_count"] = int(m[2])
        interval = IntervalStats(min_ms=int(m[3]), max_ms=int(m[4]), avg_ms=int(m[5]))
        if m[6]:
            interval["last_ms"] = int(m[6])
        entry[direction + "_interval"] = interval
        return
    if m := re.match(r"(Rx|Tx) Count:\s*(\d+)", line):
        entry[m[1].lower() + "_count"] = int(m[2])
        return
    if m := _WATERMARKS.fullmatch(line):
        entry["elapsed_time_watermarks"] = [int(m[1]), int(m[2])]
        entry["elapsed_time_last"] = int(m[3])
        return
    if m := re.match(r"Session state is\s+(\S+)", line):
        entry["state"] = m[1]
        return
    if m := re.match(r"Echo Tx Int:\s*(\d+)", line):
        entry.setdefault("echo_tx_interval_ms", int(m[1]))
        return
    if m := re.match(r"Holddown\s*\(hits\):\s*(\d+)", line):
        entry["holddown_ms"] = int(m[1])
    for pattern, keys in _NUMERIC_FIELDS:
        if m := pattern.fullmatch(line):
            entry.update(zip(keys, map(int, m.groups()), strict=True))
            return


def _parse_details(lines: list[str], entry: dict) -> None:
    for index, raw in enumerate(lines):
        line = " ".join(raw.split())
        if line.startswith("Last packet:"):
            entry["last_packet"] = _parse_packet(lines[index:])
            continue
        if m := _STATE.fullmatch(line):
            entry["state"] = m[1]
            entry["echo_enabled"] = not m[2]
            if m[3]:
                entry["echo_tx_interval_ms"] = int(m[3])
        elif m := re.match(r"Type:\s*(\S+)", line):
            entry["session_type"] = m[1]
        elif m := re.match(r"OurAddr:\s*(\S+)", line):
            entry["local_address"] = m[1]
        elif line.startswith("Session Host: "):
            entry["session_host"] = line.removeprefix("Session Host: ")
        elif line.startswith("Registered protocols: "):
            entry["registered_protocols"] = (
                line.partition(":")[2].replace(",", " ").split()
            )
        elif m := re.match(r"Uptime:\s*(\S+)", line):
            entry["uptime"] = m[1]
        else:
            _parse_timers(line, entry)
            _parse_counter(line, entry)


def _parse_session(
    summary: re.Match[str], lines: list[str], family: str | None
) -> BfdSessionEntry:
    entry: dict = {
        "neighbor_address": summary["neighbor"],
        "interface": canonical_interface_name(summary["interface"], os=OS.CISCO_IOS),
        "summary_state": summary["state"],
        "state": summary["state"],
        "ld_rd": summary["ld_rd"],
        "rh_rs": summary["rh_rs"],
    }
    if family:
        entry["address_family"] = family
    if summary["local"]:
        entry["local_address"] = summary["local"]
    if summary["hold"]:
        entry["holdown"] = int(summary["hold"])
        entry["holdown_multiplier"] = int(summary["mult"])
    _parse_details(lines, entry)
    return cast(BfdSessionEntry, entry)


def _sessions(output: str) -> Iterator[BfdSessionEntry]:
    family = None
    summary = None
    lines: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if (
            not line
            or line.startswith(
                ("NeighAddr ", "OurAddr ", "show bfd ", "Load for ", "Time source ")
            )
            or "#show " in line
        ):
            continue
        match = _SUMMARY.match(line)
        if match or line in {"IPv4 Sessions", "IPv6 Sessions"}:
            if summary:
                yield _parse_session(summary, lines, family)
            summary = match
            lines = []
            if not match:
                family = line.split()[0]
        elif summary:
            lines.append(line)
    if summary:
        yield _parse_session(summary, lines, family)


@register(
    OS.CISCO_IOS,
    rf"show bfd neighbors interface (?P<interface>{INTERFACE_ARGUMENT}) details",
)
@register(OS.CISCO_IOS, r"show bfd neighbors client (?P<client>[^\s*]+) details")
@register(OS.CISCO_IOS, rf"show bfd neighbors ipv4 (?P<address>{IPV4_ADDRESS}) details")
@register(OS.CISCO_IOS, r"show bfd neighbors ipv6 (?P<address>[\dA-Fa-f:.]+) details")
@register(
    OS.CISCO_IOSXE,
    rf"show bfd neighbors interface (?P<interface>{INTERFACE_ARGUMENT}) details",
)
@register(OS.CISCO_IOSXE, r"show bfd neighbors client (?P<client>[^\s*]+) details")
@register(
    OS.CISCO_IOSXE, rf"show bfd neighbors ipv4 (?P<address>{IPV4_ADDRESS}) details"
)
@register(OS.CISCO_IOSXE, r"show bfd neighbors ipv6 (?P<address>[\dA-Fa-f:.]+) details")
@register(OS.CISCO_IOSXE, "show bfd neighbors details")
@register(OS.CISCO_IOS, "show bfd neighbors details")
class ShowBfdNeighborsDetailsParser(
    BaseParser[ShowBfdNeighborsDetailsResult, "ShowBfdNeighborsDetailsResultWithNulls"],
):
    """Parser for 'show bfd neighbors details' on IOS and IOS-XE.

    Parses BFD neighbor session details including state, timers,
    registered protocols, and session statistics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBfdNeighborsDetailsResult:
        """Parse 'show bfd neighbors details' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed BFD neighbor details keyed by neighbor address,
            then by interface name.

        Raises:
            ValueError: If no BFD neighbor entries found in output.
        """
        neighbors: dict[str, dict[str, BfdSessionEntry]] = {}
        for session in _sessions(output):
            interfaces = neighbors.setdefault(session["neighbor_address"], {})
            interfaces[session["interface"]] = session

        if not neighbors:
            msg = "No BFD neighbor detail entries found in output"
            raise ValueError(msg)

        return {"neighbors": neighbors}
