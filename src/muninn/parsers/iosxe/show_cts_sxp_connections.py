"""Parse IOS-XE show cts sxp connections output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import IP_ADDRESS, PLACEHOLDER, Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_sxp_connections import (
        ShowCtsSxpConnectionsResultWithNulls,
    )


RoleName = Annotated[str, SchemaDoc("Role printed beside the SXP connection status.")]
TimerName = Annotated[str, SchemaDoc("Timer name, such as `Keepalive` or `Hold`.")]


class Role(TypedDict):
    """One side of a bidirectional connection."""

    status: str
    duration: NotRequired[str]
    hold_time_seconds: NotRequired[int]
    tcp_conn_fd: NotRequired[int]


class Connection(TypedDict):
    """Single or paired connection states with optional detail fields."""

    status: NotRequired[str]
    duration: NotRequired[str]
    roles: NotRequired[dict[RoleName, Role]]
    version: NotRequired[int]
    capability: NotRequired[str]
    hold_time_seconds: NotRequired[int]
    local_mode: NotRequired[str]
    instance: NotRequired[int]
    tcp_conn_fd: NotRequired[int]
    tcp_conn_password: NotRequired[str]
    timers: NotRequired[dict[TimerName, str]]


class Family(TypedDict):
    """Connections and printed total for one address family."""

    connections: dict[NeighborAddress, dict[SourceAddress, Connection]]
    total_connections: NotRequired[int]


class ShowCtsSxpConnectionsResult(TypedDict):
    """Global SXP settings and connections by peer and source IP."""

    sxp: str
    default_key_chain: NotRequired[str]
    default_key_chain_name: NotRequired[str]
    peer_sequence_traverse_limit_import: NotRequired[int]
    highest_version_supported: NotRequired[int]
    default_password: NotRequired[str]
    default_source_ip: NotRequired[str]
    default_source_ipv6: NotRequired[str]
    connection_retry_open_period_seconds: NotRequired[int]
    reconcile_period_seconds: NotRequired[int]
    retry_open_timer: NotRequired[str]
    peer_sequence_traverse_limit_export: NotRequired[int]
    connections: NotRequired[dict[NeighborAddress, dict[SourceAddress, Connection]]]
    total_connections: NotRequired[int]
    families: NotRequired[dict[AddressFamily, Family]]


_EMPTY = r"There are no SXP (?:IPv[46] )?Connections\."
_DURATION = r"(\d+:\d+:\d+:\d+) \(dd:hr:mm:sec\)"


def _settings(lines: Lines) -> ShowCtsSxpConnectionsResult:
    result = ShowCtsSxpConnectionsResult(sxp=lines.expect(r"SXP\s*: (.+)")[1])
    if version := lines.take(r"Highest Version Supported: (\d+)"):
        result["highest_version_supported"] = int(version[1])
    if password := lines.value(r"Default Password\s*: (.+)"):
        result["default_password"] = password
    if chain := lines.value("Default Key-Chain: (.+)"):
        result["default_key_chain"] = chain
    if name := lines.value("Default Key-Chain Name: (.+)"):
        result["default_key_chain_name"] = name
    if source := lines.value("Default Source IP: (.+)"):
        result["default_source_ip"] = source
    if ipv6 := lines.value("Default Source IPv6: (.+)"):
        result["default_source_ipv6"] = ipv6
    _periods(lines, result)
    return result


def _periods(lines: Lines, result: ShowCtsSxpConnectionsResult) -> None:
    if retry := lines.take(r"Connection retry open period: (\d+) secs"):
        result["connection_retry_open_period_seconds"] = int(retry[1])
    if reconcile := lines.take(r"Reconcile period: (\d+) secs"):
        result["reconcile_period_seconds"] = int(reconcile[1])
    if timer := lines.value("Retry open timer is (.+)"):
        result["retry_open_timer"] = timer
    if (
        export := lines.number("Peer-Sequence traverse limit for export: (.+)")
    ) is not None:
        result["peer_sequence_traverse_limit_export"] = export
    if (
        limit := lines.number("Peer-Sequence traverse limit for import: (.+)")
    ) is not None:
        result["peer_sequence_traverse_limit_import"] = limit


def _connection(status: str) -> Connection:
    if "::" not in status:
        return Connection(status=status)
    roles: dict[str, Role] = {}
    for part in status.split("::"):
        match = re.fullmatch(r"(.+?)\s*\(([^()]+)\)", part.strip())
        if not match or match[2] in roles:
            raise ValueError(f"Invalid connection status: {status}")
        roles[match[2]] = Role(status=match[1])
    return Connection(roles=roles)


def _durations(entry: Connection, text: str) -> None:
    durations = re.split(r"\s*::\s*", text)
    roles = list(entry.get("roles", {}).values())
    if len(durations) != (len(roles) or 1):
        raise ValueError(f"Unpaired SXP durations: {text}")
    for index, part in enumerate(durations):
        match = re.fullmatch(_DURATION, part)
        if not match:
            raise ValueError(f"Invalid SXP duration: {text}")
        if roles:
            roles[index]["duration"] = match[1]
        else:
            entry["duration"] = match[1]


def _brief(lines: Lines) -> tuple[str, str, Connection]:
    row = lines.expect(
        rf"({IP_ADDRESS})\s+({IP_ADDRESS})\s+"
        rf"(?:(.+?)\s+(?:(\d+:\d+:\d+:\d+ .+)|{PLACEHOLDER})|(\S+))"
    )
    entry = _connection(row[3] or row[5])
    if row[4]:
        _durations(entry, row[4])
    return row[1], row[2], entry


def _holds(lines: Lines, entry: Connection) -> None:
    if hold := lines.take(r"Conn hold time\s*: (\d+) seconds"):
        entry["hold_time_seconds"] = int(hold[1])
    while row := lines.take(r"(.+?) Conn hold time\s*: (\d+) seconds"):
        role = entry.get("roles", {}).get(row[1])
        if not role or "hold_time_seconds" in role:
            raise ValueError(f"Unexpected role hold time: {row[0]}")
        role["hold_time_seconds"] = int(row[2])


def _tcp(lines: Lines, entry: Connection) -> None:
    if descriptors := lines.value(r"TCP conn fd\s*: (.+)"):
        # The CLI prints -1 for a connection that isn't up.
        if re.fullmatch(r"-?\d+", descriptors):
            entry["tcp_conn_fd"] = int(descriptors)
        else:
            while continuation := lines.take(r"-?\d+\([^()]+\)(?:\s+-?\d+\([^()]+\))*"):
                descriptors += " " + continuation[0]
            for token in descriptors.split():
                match = re.fullmatch(r"(-?\d+)\(([^()]+)\)", token)
                role = entry.get("roles", {}).get(match[2]) if match else None
                if not match or not role or "tcp_conn_fd" in role:
                    raise ValueError(f"Invalid TCP conn fd: {descriptors}")
                role["tcp_conn_fd"] = int(match[1])
    if password := lines.value("TCP conn password: (.+)"):
        entry["tcp_conn_password"] = password


def _timers(lines: Lines, entry: Connection) -> None:
    while timer := lines.take("(.+) timer is ((?:not )?running)"):
        timers = entry.setdefault("timers", {})
        if timer[1] in timers:
            raise ValueError(f"Duplicate SXP timer: {timer[0]}")
        timers[timer[1]] = timer[2]


def _detail(lines: Lines) -> tuple[str, str, Connection]:
    peer = lines.expect(rf"Peer IP\s*: ({IP_ADDRESS})")
    source = lines.expect(rf"Source IP\s*: ({IP_ADDRESS})")
    entry = _connection(lines.expect(r"Conn status\s*: (.+)")[1])
    if (version := lines.number(r"Conn version\s*: (.+)")) is not None:
        entry["version"] = version
    if capability := lines.value(r"Conn capability\s*: (.+)"):
        entry["capability"] = lines.comma_list(capability)
    _holds(lines, entry)
    if mode := lines.value(r"Local mode\s*: (.+)"):
        entry["local_mode"] = mode
    if instance := lines.take(r"Connection inst#\s*: (\d+)"):
        entry["instance"] = int(instance[1])
    _tcp(lines, entry)
    _timers(lines, entry)
    if duration := lines.value("Duration since last state change: (.+)"):
        _durations(entry, duration)
    return peer[1], source[1], entry


def _table(lines: Lines, family: str = "") -> Family:
    if lines.take(rf"There are no SXP {family}Connections\."):
        return Family(connections={})
    lines.expect(SEPARATOR_DASH)
    brief = lines.take(r"Peer_IP\s+Source_IP\s+Conn Status\s+Duration")
    if brief:
        lines.expect(SEPARATOR_DASH)
    connections: dict[str, dict[str, Connection]] = {}
    while not lines.next_line.startswith("Total num"):
        row = lines.next_line
        peer, source, entry = _brief(lines) if brief else _detail(lines)
        sources = connections.setdefault(peer, {})
        if source in sources:
            raise ValueError(f"Duplicate SXP connection: {row}")
        sources[source] = entry
        if not brief and not lines.take(SEPARATOR_DASH):
            break
    total = lines.expect(rf"Total num of SXP {family}Connections = (\d+)")
    return Family(connections=connections, total_connections=int(total[1]))


def read_sxp_connections(lines: Lines) -> ShowCtsSxpConnectionsResult:
    """Read standalone SXP output or the connections section of show cts."""
    result = _settings(lines)
    if lines.take(_EMPTY):
        while lines.take(_EMPTY):
            pass
        result["connections"] = {}
    elif lines.next_line.startswith("=== "):
        families: dict[str, Family] = {}
        while header := lines.take(r"=== (IPv[46]) SXP Connections ==="):
            if header[1] in families:
                raise ValueError(f"Duplicate SXP family: {header[0]}")
            families[header[1]] = _table(lines, header[1] + " ")
        result["families"] = families
    elif lines.next_line.startswith("---"):
        table = _table(lines)
        result["connections"] = table["connections"]
        result["total_connections"] = table["total_connections"]
    return result


@register(OS.CISCO_IOSXE, r"show cts sxp connections vrf (?P<vrf>\S+)")
@register(OS.CISCO_IOSXE, "show cts sxp connections brief")
@register(OS.CISCO_IOSXE, "show cts sxp connections")
class ShowCtsSxpConnectionsParser(
    BaseParser[ShowCtsSxpConnectionsResult, "ShowCtsSxpConnectionsResultWithNulls"]
):
    """Parse show cts sxp connections."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsSxpConnectionsResult:
        """Read the CLI output."""
        lines = Lines(output)
        lines.take("show cts sxp connections(?: brief)?")
        # A brief capture has a stale no-connections message before the SXP header.
        lines.take(_EMPTY)
        result = read_sxp_connections(lines)
        lines.finish()
        return result
