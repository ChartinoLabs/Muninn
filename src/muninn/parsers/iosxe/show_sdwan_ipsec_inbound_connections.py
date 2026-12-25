"""Parser for 'show sdwan ipsec inbound-connections' on IOS-XE."""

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
    from muninn.nulls.iosxe.show_sdwan_ipsec_inbound_connections import (
        ShowSdwanIpsecInboundConnectionsResultWithNulls,
    )


class Connection(TypedDict):
    """IPsec inbound connection attributes."""

    remote_tloc_address: NotRequired[str]
    remote_tloc_color: NotRequired[str]
    local_tloc_address: NotRequired[str]
    local_tloc_color: NotRequired[str]
    negotiated_encryption_algorithm: NotRequired[str]
    tc_spis: NotRequired[int]


class ShowSdwanIpsecInboundConnectionsResult(TypedDict):
    """Connections keyed by endpoint addresses and ports."""

    connections: dict[
        SourceAddress,
        dict[DestinationAddress, dict[SourcePort, dict[DestinationPort, Connection]]],
    ]


_FIELDS = {
    "remote_tloc_address": "ip",
    "remote_tloc_color": "token",
    "local_tloc_address": "ip",
    "local_tloc_color": "token",
    "negotiated_encryption_algorithm": "token",
    "tc_spis": "number",
}


@register(OS.CISCO_IOSXE, "show sdwan ipsec inbound-connections")
class ShowSdwanIpsecInboundConnectionsParser(
    BaseParser[
        ShowSdwanIpsecInboundConnectionsResult,
        "ShowSdwanIpsecInboundConnectionsResultWithNulls",
    ]
):
    """Read ipsec inbound-connections output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanIpsecInboundConnectionsResult:
        """Parse ipsec inbound-connections records."""
        rows = read_rows(output, "sdwan ipsec inbound-connections")
        heading = read_heading(
            rows,
            "SOURCE SOURCE DEST DEST REMOTE REMOTE LOCAL LOCAL NEGOTIATED",
            "IP PORT IP PORT TLOC ADDRESS TLOC COLOR TLOC ADDRESS TLOC COLOR "
            "ENCRYPTION ALGORITHM TC SPIs",
        )
        return cast(
            ShowSdwanIpsecInboundConnectionsResult,
            {"connections": read_connections(rows, heading, _FIELDS)},
        )
