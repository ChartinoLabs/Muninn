"""Parser for 'show sdwan ipsec outbound-connections' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SourceAddress
from muninn.tags import ParserTag

from ._sdwan import (
    DestinationAddress,
    DestinationPort,
    SourcePort,
    read_connections,
    read_heading,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_ipsec_outbound_connections import (
        ShowSdwanIpsecOutboundConnectionsResultWithNulls,
    )


class Connection(TypedDict):
    """IPsec outbound connection attributes."""

    spi: NotRequired[int]
    tunnel_mtu: NotRequired[int]
    remote_tloc_address: NotRequired[str]
    remote_tloc_color: NotRequired[str]
    authentication_used: NotRequired[str]
    key_hash: NotRequired[str]
    negotiated_encryption_algorithm: NotRequired[str]
    tc_spis: NotRequired[int]


class ShowSdwanIpsecOutboundConnectionsResult(TypedDict):
    """Connections keyed by endpoint addresses and ports."""

    connections: dict[
        SourceAddress,
        dict[DestinationAddress, dict[SourcePort, dict[DestinationPort, Connection]]],
    ]


_FIELDS = {
    "spi": "number",
    "tunnel_mtu": "number",
    "remote_tloc_address": "ip",
    "remote_tloc_color": "token",
    "authentication_used": "token",
    "key_hash": "token",
    "negotiated_encryption_algorithm": "token",
    "tc_spis": "number",
}


@register(OS.CISCO_IOSXE, "show sdwan ipsec outbound-connections")
class ShowSdwanIpsecOutboundConnectionsParser(
    BaseParser[
        ShowSdwanIpsecOutboundConnectionsResult,
        "ShowSdwanIpsecOutboundConnectionsResultWithNulls",
    ]
):
    """Read ipsec outbound-connections output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanIpsecOutboundConnectionsResult:
        """Parse ipsec outbound-connections records."""
        rows = read_rows(output, "sdwan ipsec outbound-connections")
        heading = read_heading(
            rows,
            "SOURCE SOURCE DEST DEST REMOTE REMOTE AUTHENTICATION NEGOTIATED",
            "IP PORT IP PORT SPI TUNNEL MTU TLOC ADDRESS TLOC COLOR USED "
            "KEY HASH ENCRYPTION ALGORITHM TC SPIs",
        )
        return cast(
            ShowSdwanIpsecOutboundConnectionsResult,
            {"connections": read_connections(rows, heading, _FIELDS)},
        )
