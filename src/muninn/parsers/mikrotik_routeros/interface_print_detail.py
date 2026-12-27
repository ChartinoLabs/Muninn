"""Parse 'interface print detail' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, interface_name, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_print_detail import (
        InterfacePrintDetailResultWithNulls,
    )


class Interface(TypedDict):
    """Properties and link history of one interface."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    default_name: NotRequired[str]
    type: str
    mtu: NotRequired[int | str]
    actual_mtu: NotRequired[int]
    l2mtu: NotRequired[int]
    max_l2mtu: NotRequired[int]
    mac_address: NotRequired[str]
    ifname: NotRequired[str]
    ifindex: NotRequired[int]
    id: NotRequired[str]
    fast_path: NotRequired[bool]
    last_link_down_time: NotRequired[str]
    last_link_up_time: NotRequired[str]
    link_downs: NotRequired[int]


class InterfacePrintDetailResult(TypedDict):
    """Interfaces grouped by VRF when the CLI prints one."""

    interfaces: NotRequired[dict[InterfaceName, Interface]]
    vrfs: NotRequired[dict[VrfName, dict[InterfaceName, Interface]]]


@register(OS.MIKROTIK_ROUTEROS, "interface print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface print terse")
@register(OS.MIKROTIK_ROUTEROS, "interface print detail without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface print detail")
class InterfacePrintDetailParser(
    BaseParser[InterfacePrintDetailResult, "InterfacePrintDetailResultWithNulls"]
):
    """Read the detail and terse interface menus."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> InterfacePrintDetailResult:
        """Parse 'interface print detail' output."""
        result = InterfacePrintDetailResult()
        for line, fields in print_rows(output):
            name = interface_name(identifier(fields, "name", line))
            vrf = fields.pop("vrf", None)
            if populated(vrf):
                interfaces = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                interfaces = result.setdefault("interfaces", {})
            add(interfaces, name, entry(Interface, fields, line), line)
        if not result:
            raise ValueError("No interfaces found")
        return result
