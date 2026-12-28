"""Parse IOS-XE IPv6 PIM interfaces."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import add_fields, fields, table_rows
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_interface import (
        ShowIpv6PimInterfaceResultWithNulls,
    )


class PimInterface(TypedDict, total=False):
    """PIM state and designated router on one interface."""

    pim: str
    neighbor_count: int
    hello_interval: int | str
    dr_priority: int
    address: str
    designated_router: str


class ShowIpv6PimInterfaceResult(TypedDict):
    """PIM state by interface name."""

    interfaces: dict[InterfaceName, PimInterface]


_ROW = re.compile(
    rf"({INTERFACE_NAME}) *(?P<pim>\S+) (?P<neighbor_count>\S+) "
    r"(?P<hello_interval>\S+) (?P<dr_priority>\S+)"
)
_DETAILS = (
    re.compile(r"Address: (?P<address>\S+)"),
    re.compile(r"DR *: (?P<designated_router>.+)"),
)


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 pim vrf (?P<vrf>{VRF_ARGUMENT}) interface",
    doc_template="show ipv6 pim vrf <vrf> interface",
)
@register(OS.CISCO_IOSXE, "show ipv6 pim interface")
class ShowIpv6PimInterfaceParser(
    BaseParser[ShowIpv6PimInterfaceResult, "ShowIpv6PimInterfaceResultWithNulls"]
):
    """Parse show ipv6 pim interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimInterfaceResult:
        """Associate address and DR lines with their interface row."""
        interfaces: dict[str, PimInterface] = {}
        current = None
        for line in table_rows(
            output,
            "Interface PIM Nbr Hello DR",
            "Count Intvl Prior",
            key=INTERFACE_NAME,
            columns=("PIM", "Nbr", "Hello", "DR"),
        ):
            if match := _ROW.fullmatch(line):
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
                if name in interfaces:
                    raise ValueError(f"Duplicate PIM interface: {line}")
                current = fields(match, "neighbor_count", "dr_priority")
                interfaces[name] = cast(PimInterface, current)
            elif current is not None:
                add_fields(current, line, _DETAILS)
            else:
                raise ValueError(f"Unexpected PIM row: {line}")
        return {"interfaces": interfaces}
