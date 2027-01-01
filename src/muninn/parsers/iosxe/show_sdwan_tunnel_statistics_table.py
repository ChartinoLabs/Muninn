"""Parser for 'show sdwan tunnel statistics table' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import Protocol, insert
from ._sdwan_tables import cells, missing, number
from ._security import CELL
from .show_sdwan_bfd_sessions import RemoteColor, SystemIp

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_tunnel_statistics_table import (
        ShowSdwanTunnelStatisticsTableResultWithNulls,
    )

LocalColor = Annotated[str, SchemaDoc("Local TLOC color.")]


class TunnelStatisticsEntry(TypedDict):
    """Schema for a single tunnel statistics entry."""

    protocol: str
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    system_ip: str
    local_color: str
    remote_color: str
    tunnel_mtu: int
    tcp_mss_adjust: int
    tx_pkts: int
    tx_octets: int
    rx_pkts: int
    rx_octets: int
    ipv6_tx_pkts: int
    ipv6_tx_octets: int
    ipv6_rx_pkts: int
    ipv6_rx_octets: int
    tx_ipv4_mcast_pkts: int
    tx_ipv4_mcast_octets: int
    rx_ipv4_mcast_pkts: int
    rx_ipv4_mcast_octets: int
    tx_ipv6_mcast_pkts: NotRequired[int]
    tx_ipv6_mcast_octets: NotRequired[int]
    rx_ipv6_mcast_pkts: NotRequired[int]
    rx_ipv6_mcast_octets: NotRequired[int]


class ShowSdwanTunnelStatisticsTableResult(TypedDict):
    """Tunnels by remote system IP, local color, remote color, and protocol."""

    tunnels: dict[
        SystemIp,
        dict[LocalColor, dict[RemoteColor, dict[Protocol, TunnelStatisticsEntry]]],
    ]


# Check both sets of identifiers so a damaged or missing column cannot hide a row.
_ROW_START = re.compile(
    rf"\S+\s+{IPV4_ADDRESS}\s+{IPV4_ADDRESS}\s+"
    rf"(?:\d+|\S+\s+\d+|\S+\s+\S+\s+{IPV4_ADDRESS})(?:\s|$)|"
    rf"(?:\S+\s+){{2,3}}\d+\s+\d+\s+{IPV4_ADDRESS}"
)
_IPV6_MULTICAST = (
    "tx_ipv6_mcast_pkts",
    "tx_ipv6_mcast_octets",
    "rx_ipv6_mcast_pkts",
    "rx_ipv6_mcast_octets",
)


@register(OS.CISCO_IOSXE, "show sdwan tunnel statistics table")
class ShowSdwanTunnelStatisticsTableParser(
    BaseParser[
        ShowSdwanTunnelStatisticsTableResult,
        "ShowSdwanTunnelStatisticsTableResultWithNulls",
    ],
):
    """Parser for 'show sdwan tunnel statistics table' command.

    Example output:
        PROTOCOL  SOURCE IP  DEST IP     PORT   PORT   SYSTEM IP  ...
        ipsec     150.0.5.1  150.0.0.1   12346  12346  20.0.0.20  ...
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    _ROW_PATTERN = re.compile(
        r"^(?P<protocol>\S+)\s+"
        rf"(?P<source_ip>{IPV4_ADDRESS})\s+"
        rf"(?P<dest_ip>{IPV4_ADDRESS})\s+"
        r"(?P<source_port>\d+)\s+"
        r"(?P<dest_port>\d+)\s+"
        rf"(?P<system_ip>{IPV4_ADDRESS})\s+"
        r"(?P<local_color>\S+)\s+"
        r"(?P<remote_color>\S+)\s+"
        r"(?P<tunnel_mtu>\d+)\s+"
        r"(?P<tx_pkts>\d+)\s+"
        r"(?P<tx_octets>\d+)\s+"
        r"(?P<rx_pkts>\d+)\s+"
        r"(?P<rx_octets>\d+)\s+"
        r"(?P<tcp_mss_adjust>\d+)\s+"
        r"(?P<ipv6_tx_pkts>\d+)\s+"
        r"(?P<ipv6_tx_octets>\d+)\s+"
        r"(?P<ipv6_rx_pkts>\d+)\s+"
        r"(?P<ipv6_rx_octets>\d+)\s+"
        r"(?P<tx_ipv4_mcast_pkts>\d+)\s+"
        r"(?P<tx_ipv4_mcast_octets>\d+)\s+"
        r"(?P<rx_ipv4_mcast_pkts>\d+)\s+"
        r"(?P<rx_ipv4_mcast_octets>\d+)(?=\s|$)"
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanTunnelStatisticsTableResult:
        """Keep both endpoints and counters for each tunnel protocol."""
        result = ShowSdwanTunnelStatisticsTableResult(tunnels={})
        heading = ""
        for line in output.splitlines():
            line = line.strip()
            if re.match(r"PROTOCOL\s+SOURCE IP\s+DEST IP", line):
                heading = line
            match = cls._ROW_PATTERN.match(line)
            if not match:
                if _ROW_START.match(line):
                    raise ValueError(f"Invalid tunnel statistics row: {line}")
                continue

            entry = _build_entry(match)
            _read_multicast(entry, match, heading)
            local = result["tunnels"].setdefault(entry["system_ip"], {})
            remote = local.setdefault(entry["local_color"], {})
            protocols = remote.setdefault(entry["remote_color"], {})
            insert(protocols, entry["protocol"], entry, line)

        if not result["tunnels"]:
            raise ValueError("No tunnel statistics entries found in output")
        return result


def _build_entry(match: re.Match[str]) -> TunnelStatisticsEntry:
    """Build a TunnelStatisticsEntry from a regex match."""
    return TunnelStatisticsEntry(
        protocol=match.group("protocol"),
        source_ip=match.group("source_ip"),
        dest_ip=match.group("dest_ip"),
        source_port=int(match.group("source_port")),
        dest_port=int(match.group("dest_port")),
        system_ip=match.group("system_ip"),
        local_color=match.group("local_color"),
        remote_color=match.group("remote_color"),
        tunnel_mtu=int(match.group("tunnel_mtu")),
        tcp_mss_adjust=int(match.group("tcp_mss_adjust")),
        tx_pkts=int(match.group("tx_pkts")),
        tx_octets=int(match.group("tx_octets")),
        rx_pkts=int(match.group("rx_pkts")),
        rx_octets=int(match.group("rx_octets")),
        ipv6_tx_pkts=int(match.group("ipv6_tx_pkts")),
        ipv6_tx_octets=int(match.group("ipv6_tx_octets")),
        ipv6_rx_pkts=int(match.group("ipv6_rx_pkts")),
        ipv6_rx_octets=int(match.group("ipv6_rx_octets")),
        tx_ipv4_mcast_pkts=int(match.group("tx_ipv4_mcast_pkts")),
        tx_ipv4_mcast_octets=int(match.group("tx_ipv4_mcast_octets")),
        rx_ipv4_mcast_pkts=int(match.group("rx_ipv4_mcast_pkts")),
        rx_ipv4_mcast_octets=int(match.group("rx_ipv4_mcast_octets")),
    )


def _read_multicast(
    entry: TunnelStatisticsEntry, match: re.Match[str], heading: str
) -> None:
    """Use the heading to locate blank cells in a short IPv6 multicast row."""
    line = match.string
    values = CELL.findall(line, match.end())
    if heading:
        if "PKTS OCTETS PKTS OCTETS" not in " ".join(heading.split()):
            return
        if len(values) < 4:
            columns = cells(line, heading)
            if len(columns) != 26 or not all(columns[:22]):
                raise ValueError(f"Invalid tunnel statistics row: {line}")
            values = columns[22:]
    elif len(values) < 4 or not all(v.isdecimal() or missing(v) for v in values[:4]):
        return
    for key, value in zip(_IPV6_MULTICAST, values, strict=False):
        if not missing(value):
            entry[key] = number(value, line)
