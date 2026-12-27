"""Parse 'interface bonding print detail' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._print_rows import named_rows, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_bonding_print_detail import (
        InterfaceBondingPrintDetailResultWithNulls,
    )


class Bond(TypedDict):
    """Bond members, monitoring, and LACP settings."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    mtu: NotRequired[int | str]
    mac_address: str
    arp: str
    arp_timeout: str
    slaves: list[str]
    mode: str
    primary: NotRequired[str]
    link_monitoring: str
    arp_interval: str
    arp_ip_targets: NotRequired[list[str]]
    mii_interval: str
    down_delay: str
    up_delay: str
    lacp_rate: str
    transmit_hash_policy: str
    min_links: NotRequired[int]


class InterfaceBondingPrintDetailResult(TypedDict):
    """Bonds keyed by their interface names."""

    interfaces: dict[InterfaceName, Bond]


@register(OS.MIKROTIK_ROUTEROS, "interface bonding print detail without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface bonding print detail")
class InterfaceBondingPrintDetailParser(
    BaseParser[
        InterfaceBondingPrintDetailResult, "InterfaceBondingPrintDetailResultWithNulls"
    ]
):
    """Read bonding interfaces and their member links."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceBondingPrintDetailResult:
        """Parse 'interface bonding print detail' output."""
        return {"interfaces": named_rows(print_rows(output), Bond, interfaces=True)}
