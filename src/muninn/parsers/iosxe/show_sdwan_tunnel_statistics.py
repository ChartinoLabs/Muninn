"""Parser for 'show sdwan tunnel statistics' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SourceAddress
from muninn.tags import ParserTag

from ._sdwan import (
    DestinationAddress,
    DestinationPort,
    Protocol,
    SourcePort,
    insert,
    read_properties,
    read_row,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_tunnel_statistics import (
        ShowSdwanTunnelStatisticsResultWithNulls,
    )


class TunnelStatistics(TypedDict):
    """Tunnel details and counters selected by the statistics command."""

    system_ip: NotRequired[str]
    local_color: NotRequired[str]
    remote_color: NotRequired[str]
    tunnel_mtu: NotRequired[int]
    tx_pkts: NotRequired[int]
    tx_octets: NotRequired[int]
    rx_pkts: NotRequired[int]
    rx_octets: NotRequired[int]
    tcp_mss_adjust: NotRequired[int]
    ipv6_tx_pkts: NotRequired[int]
    ipv6_tx_octets: NotRequired[int]
    ipv6_rx_pkts: NotRequired[int]
    ipv6_rx_octets: NotRequired[int]
    tx_ipv4_mcast_pkts: NotRequired[int]
    tx_ipv4_mcast_octets: NotRequired[int]
    rx_ipv4_mcast_pkts: NotRequired[int]
    rx_ipv4_mcast_octets: NotRequired[int]
    tx_ipv6_mcast_pkts: NotRequired[int]
    tx_ipv6_mcast_octets: NotRequired[int]
    rx_ipv6_mcast_pkts: NotRequired[int]
    rx_ipv6_mcast_octets: NotRequired[int]
    bfd_echo_tx_pkts: NotRequired[int]
    bfd_echo_rx_pkts: NotRequired[int]
    bfd_echo_tx_octets: NotRequired[int]
    bfd_echo_rx_octets: NotRequired[int]
    bfd_pmtu_tx_pkts: NotRequired[int]
    bfd_pmtu_rx_pkts: NotRequired[int]
    bfd_pmtu_tx_octets: NotRequired[int]
    bfd_pmtu_rx_octets: NotRequired[int]
    fec_rx_data_pkts: NotRequired[int]
    fec_rx_parity_pkts: NotRequired[int]
    fec_tx_data_pkts: NotRequired[int]
    fec_tx_parity_pkts: NotRequired[int]
    fec_reconstruct_pkts: NotRequired[int]
    ipsec_decrypt_inbound: NotRequired[int]
    ipsec_rx_auth_failures: NotRequired[int]
    ipsec_rx_failures: NotRequired[int]
    ipsec_encrypt_outbound: NotRequired[int]
    ipsec_tx_auth_failures: NotRequired[int]
    ipsec_tx_failures: NotRequired[int]
    pktdup_rx: NotRequired[int]
    pktdup_rx_other: NotRequired[int]
    pktdup_rx_this: NotRequired[int]
    pktdup_tx: NotRequired[int]
    pktdup_tx_other: NotRequired[int]
    fec_capable: NotRequired[bool]
    fec_dynamic: NotRequired[bool]
    pktdup_capable: NotRequired[bool]


class ShowSdwanTunnelStatisticsResult(TypedDict):
    """Tunnel statistics keyed by addresses, protocol, and ports."""

    tunnels: dict[
        SourceAddress,
        dict[
            DestinationAddress,
            dict[Protocol, dict[SourcePort, dict[DestinationPort, TunnelStatistics]]],
        ],
    ]


_HEADER_START = r"tunnel\s+stats"
_HEADER = (
    rf"{_HEADER_START}\s+(\S+)\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
    r"(\d+)\s+(\d+)"
)
_FIELDS = {
    "system-ip": "ip",
    "local-color": "token",
    "remote-color": "token",
    "tunnel-mtu": "number",
    "tx_pkts": "number",
    "tx_octets": "number",
    "rx_pkts": "number",
    "rx_octets": "number",
    "tcp-mss-adjust": "number",
    "ipv6_tx_pkts": "number",
    "ipv6_tx_octets": "number",
    "ipv6_rx_pkts": "number",
    "ipv6_rx_octets": "number",
    "tx_ipv4_mcast_pkts": "number",
    "tx_ipv4_mcast_octets": "number",
    "rx_ipv4_mcast_pkts": "number",
    "rx_ipv4_mcast_octets": "number",
    "tx-ipv6-mcast-pkts": "number",
    "tx-ipv6-mcast-octets": "number",
    "rx-ipv6-mcast-pkts": "number",
    "rx-ipv6-mcast-octets": "number",
    "bfd-echo-tx-pkts": "number",
    "bfd-echo-rx-pkts": "number",
    "bfd-echo-tx-octets": "number",
    "bfd-echo-rx-octets": "number",
    "bfd-pmtu-tx-pkts": "number",
    "bfd-pmtu-rx-pkts": "number",
    "bfd-pmtu-tx-octets": "number",
    "bfd-pmtu-rx-octets": "number",
    "fec-rx-data-pkts": "number",
    "fec-rx-parity-pkts": "number",
    "fec-tx-data-pkts": "number",
    "fec-tx-parity-pkts": "number",
    "fec-reconstruct-pkts": "number",
    "ipsec-decrypt-inbound": "number",
    "ipsec-rx-auth-failures": "number",
    "ipsec-rx-failures": "number",
    "ipsec-encrypt-outbound": "number",
    "ipsec-tx-auth-failures": "number",
    "ipsec-tx-failures": "number",
    "pktdup-rx": "number",
    "pktdup-rx-other": "number",
    "pktdup-rx-this": "number",
    "pktdup-tx": "number",
    "pktdup-tx-other": "number",
    "fec-capable": "boolean",
    "fec-dynamic": "boolean",
    "pktdup-capable": "boolean",
}


@register(
    OS.CISCO_IOSXE,
    r"show sdwan tunnel statistics (?P<stats_type>bfd|fec|ipsec|pkt-dup)",
    doc_template="show sdwan tunnel statistics <stats-type>",
)
@register(OS.CISCO_IOSXE, "show sdwan tunnel statistics")
class ShowSdwanTunnelStatisticsParser(
    BaseParser[
        ShowSdwanTunnelStatisticsResult, "ShowSdwanTunnelStatisticsResultWithNulls"
    ]
):
    """Read tunnel statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanTunnelStatisticsResult:
        """Parse tunnel statistics records."""
        # Keep malformed headers for read_row, but skip unrelated lines even
        # between counters so they do not terminate the current record.
        rows = deque(
            line
            for line in read_rows(output)
            if re.match(rf"{_HEADER_START}(?:\s|$)", line)
            or line.split(maxsplit=1)[0] in _FIELDS
        )
        result = ShowSdwanTunnelStatisticsResult(tunnels={})
        while rows:
            header = read_row(rows, _HEADER)
            protocol, src, dst, sport, dport = header.groups()
            protocols = result["tunnels"].setdefault(src, {}).setdefault(dst, {})
            ports = protocols.setdefault(protocol, {}).setdefault(sport, {})
            counters = cast(TunnelStatistics, read_properties(rows, _FIELDS))
            insert(ports, dport, counters, header[0])
        if not result["tunnels"]:
            raise ValueError("No tunnel statistics found")
        return result
