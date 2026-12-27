"""Parse 'interface vlan print detail' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._print_rows import named_rows, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_vlan_print_detail import (
        InterfaceVlanPrintDetailResultWithNulls,
    )


class Vlan(TypedDict):
    """VLAN tagging, ARP, and loop protection settings."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    mtu: NotRequired[int | str]
    l2mtu: NotRequired[int]
    mac_address: NotRequired[str]
    arp: str
    arp_timeout: str
    loop_protect: str
    loop_protect_status: NotRequired[str]
    loop_protect_send_interval: str
    loop_protect_disable_time: str
    vlan_id: NotRequired[int]
    interface: str
    use_service_tag: bool


class InterfaceVlanPrintDetailResult(TypedDict):
    """VLAN interfaces by name, including VLAN IDs shared across links."""

    interfaces: dict[InterfaceName, Vlan]


@register(OS.MIKROTIK_ROUTEROS, "interface vlan print detail without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface vlan print detail")
class InterfaceVlanPrintDetailParser(
    BaseParser[
        InterfaceVlanPrintDetailResult, "InterfaceVlanPrintDetailResultWithNulls"
    ]
):
    """Read VLAN interfaces and their parent links."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceVlanPrintDetailResult:
        """Parse 'interface vlan print detail' output."""
        return {"interfaces": named_rows(print_rows(output), Vlan, interfaces=True)}
