"""Parse 'ip neighbor print detail' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import mac_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_neighbor_print_detail import (
        IpNeighborPrintDetailResultWithNulls,
    )


NeighborMac = Annotated[str, SchemaDoc("MAC address of the discovered neighbor.")]


class Neighbor(TypedDict):
    """Discovery interfaces and advertised system information."""

    interface: list[str]
    address: NotRequired[str]
    address4: NotRequired[str]
    address6: NotRequired[str]
    identity: NotRequired[str]
    platform: NotRequired[str]
    version: NotRequired[str]
    unpack: NotRequired[str]
    age: NotRequired[str]
    uptime: NotRequired[str]
    software_id: NotRequired[str]
    board: NotRequired[str]
    ipv6: NotRequired[bool]
    interface_name: NotRequired[str]
    system_description: NotRequired[str]
    system_caps: NotRequired[list[str]]
    system_caps_enabled: NotRequired[list[str]]


class IpNeighborPrintDetailResult(TypedDict):
    """Discovered neighbors by MAC address."""

    neighbors: dict[NeighborMac, Neighbor]


@register(OS.MIKROTIK_ROUTEROS, "ip neighbor print detail without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip neighbor print detail")
class IpNeighborPrintDetailParser(
    BaseParser[IpNeighborPrintDetailResult, "IpNeighborPrintDetailResultWithNulls"]
):
    """Read discovered neighbors by MAC address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP, ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> IpNeighborPrintDetailResult:
        """Parse 'ip neighbor print detail' output."""
        return {"neighbors": mac_rows(output, Neighbor)}
