"""Parse show sdwan omp multicast-routes on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    GroupAddress,
    NeighborAddress,
    SchemaDoc,
    SourceAddress,
)
from muninn.tags import ParserTag

from ._fhs import MISSING
from ._fields import add
from ._sdwan import read_row
from ._sdwan_tables import missing, table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_multicast_routes import (
        ShowSdwanOmpMulticastRoutesResultWithNulls,
    )


TenantId = Annotated[str, SchemaDoc("Tenant ID.")]
VpnId = Annotated[str, SchemaDoc("VPN ID.")]
Originator = Annotated[str, SchemaDoc("Source originator IP address.")]

Destination = Annotated[str, SchemaDoc("Multicast route destination address.")]
RouteType = Annotated[str, SchemaDoc("Multicast route type.")]


class MulticastPath(TypedDict):
    """Route status and rendezvous point for one advertising peer."""

    status: NotRequired[list[str]]
    rp: NotRequired[str]


class MulticastRoutes(TypedDict):
    """Routes keyed by type, group, source, originator, destination, and peer."""

    routes: dict[
        RouteType,
        dict[
            GroupAddress,
            dict[
                SourceAddress,
                dict[
                    Originator, dict[Destination, dict[NeighborAddress, MulticastPath]]
                ],
            ],
        ],
    ]


class ShowSdwanOmpMulticastRoutesResult(TypedDict):
    """Multicast routes grouped by address family, tenant, and VPN."""

    address_families: dict[AddressFamily, dict[TenantId, dict[VpnId, MulticastRoutes]]]


_ROW = (
    r"(?:(?:(\S+)\s+)?(\d+)\s+(\S+)\s+(\d+)\s+"
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+)?"
    rf"({IPV4_ADDRESS})(?:\s+({IPV4_ADDRESS}|{MISSING}))?(?:\s+(\S+))?"
)


def _peers(
    result: ShowSdwanOmpMulticastRoutesResult, family: str, row: re.Match[str]
) -> dict[str, MulticastPath]:
    tenants = result["address_families"].setdefault(family, {})
    vpns = tenants.setdefault(row[2], {})
    vpn = vpns.setdefault(row[4], MulticastRoutes(routes={}))
    groups = vpn["routes"].setdefault(row[3], {})
    originators = groups.setdefault(row[7], {}).setdefault(row[8], {})
    return originators.setdefault(row[5], {}).setdefault(row[6], {})


@register(OS.CISCO_IOSXE, "show sdwan omp multicast-routes")
class ShowSdwanOmpMulticastRoutesParser(
    BaseParser[
        ShowSdwanOmpMulticastRoutesResult, "ShowSdwanOmpMulticastRoutesResultWithNulls"
    ]
):
    """Parse show sdwan omp multicast-routes output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpMulticastRoutesResult:
        """Read the CLI records and reject unexpected rows."""
        rows = table_rows(
            output,
            "FAMILY TENANT TYPE VPN ORIGINATOR DESTINATION GROUP SOURCE PEER RP STATUS",
        )
        result = ShowSdwanOmpMulticastRoutesResult(address_families={})
        family = None
        peers = None
        while rows:
            row = read_row(rows, _ROW)
            family = row[1] or family
            if family is None:
                raise ValueError(f"Missing address family: {row[0]}")
            if row[2]:
                peers = _peers(result, family, row)
            if peers is None:
                raise ValueError(f"Missing multicast route: {row[0]}")
            path = MulticastPath()
            if not missing(row[11]):
                path["status"] = row[11].split(",")
            if not missing(row[10]):
                path["rp"] = row[10]
            add(peers, row[9], path, row[0])
        return result
