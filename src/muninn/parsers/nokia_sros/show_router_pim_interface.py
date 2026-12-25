"""Parser for 'show router pim interface' on Nokia SR OS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._router_table import (
    address_line,
    data_lines,
    interface_name,
    is_placeholder,
    match_row,
    read_number,
    read_table,
    records,
)
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_pim_interface import (
        ShowRouterPimInterfaceResultWithNulls,
    )


class PimInterfaceEntry(TypedDict):
    """PIM settings and the elected designated router."""

    admin_state: str
    oper_state: str
    dr_priority: NotRequired[int]
    hello_interval: int
    multicast_send: str
    designated_router: NotRequired[str]


class PimInterfaces(TypedDict):
    """PIM interfaces and totals for one address family."""

    interfaces: dict[InterfaceName, PimInterfaceEntry]
    total_interfaces: int
    total_tunnel_interfaces: int


class ShowRouterPimInterfaceResult(TypedDict):
    """PIM interfaces by address family."""

    address_families: dict[AddressFamily, PimInterfaces]


@register(OS.NOKIA_SROS, "show router pim interface")
class ShowRouterPimInterfaceParser(
    BaseParser[ShowRouterPimInterfaceResult, "ShowRouterPimInterfaceResultWithNulls"]
):
    """Parse 'show router pim interface' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterPimInterfaceResult:
        """Read the optional DR line with its interface."""
        title, rows, totals = read_table(
            data_lines(output),
            r"PIM Interfaces (\S+)",
            ("Interface Adm Opr DR Prty Hello Intvl Mcast Send", "DR"),
            r"Interfaces\s*:\s*(\d+)\s+Tunnel-Interfaces\s*:\s*(\d+)",
        )
        interfaces: dict[str, PimInterfaceEntry] = {}
        for line, details in records(rows):
            row = match_row(r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)", line)
            entry = PimInterfaceEntry(
                admin_state=row[2],
                oper_state=row[3],
                hello_interval=int(row[5]),
                multicast_send=row[6],
            )
            if not is_placeholder(row[4]):
                entry["dr_priority"] = read_number(row[4], row.string)
            if address := address_line(details):
                entry["designated_router"] = address
            interfaces[interface_name(row, interfaces)] = entry
        family = PimInterfaces(
            interfaces=interfaces,
            total_interfaces=int(totals[1]),
            total_tunnel_interfaces=int(totals[2]),
        )
        return {"address_families": {title[1]: family}}
