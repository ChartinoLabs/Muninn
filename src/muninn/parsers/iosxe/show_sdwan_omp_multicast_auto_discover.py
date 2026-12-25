"""Parse show sdwan omp multicast-auto-discover on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._sdwan import read_row
from ._sdwan_tables import missing, table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_multicast_auto_discover import (
        ShowSdwanOmpMulticastAutoDiscoverResultWithNulls,
    )


TenantId = Annotated[str, SchemaDoc("Tenant ID.")]
VpnId = Annotated[str, SchemaDoc("VPN ID.")]
Originator = Annotated[str, SchemaDoc("Source originator IP address.")]


class ShowSdwanOmpMulticastAutoDiscoverResult(TypedDict):
    """Peer status codes by family, tenant, VPN, and source originator."""

    address_families: dict[
        AddressFamily,
        dict[TenantId, dict[VpnId, dict[Originator, dict[NeighborAddress, list[str]]]]],
    ]


_ROW = (
    rf"(?:(?:(\S+)\s+)?(\d+)\s+(\d+)\s+({IPV4_ADDRESS})\s+)?"
    rf"({IPV4_ADDRESS})(?:\s+(\S+))?"
)


@register(OS.CISCO_IOSXE, "show sdwan omp multicast-auto-discover")
class ShowSdwanOmpMulticastAutoDiscoverParser(
    BaseParser[
        ShowSdwanOmpMulticastAutoDiscoverResult,
        "ShowSdwanOmpMulticastAutoDiscoverResultWithNulls",
    ]
):
    """Parse show sdwan omp multicast-auto-discover output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpMulticastAutoDiscoverResult:
        """Read the CLI records and reject unexpected rows."""
        rows = table_rows(output, "FAMILY TENANT VPN ORIGINATOR PEER STATUS")
        result = ShowSdwanOmpMulticastAutoDiscoverResult(address_families={})
        family = None
        peers = None
        while rows:
            row = read_row(rows, _ROW)
            family = row[1] or family
            if family is None:
                raise ValueError(f"Missing address family: {row[0]}")
            if row[2]:
                tenants = result["address_families"].setdefault(family, {})
                vpns = tenants.setdefault(row[2], {})
                peers = vpns.setdefault(row[3], {}).setdefault(row[4], {})
            if peers is None:
                raise ValueError(f"Missing originator: {row[0]}")
            codes = [] if missing(row[6]) else row[6].split(",")
            add(peers, row[5], codes, row[0])
        return result
