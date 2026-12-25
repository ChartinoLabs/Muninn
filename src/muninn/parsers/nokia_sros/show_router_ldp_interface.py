"""Parser for 'show router ldp interface' on Nokia SR OS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._router_table import (
    data_lines,
    interface_name,
    match_row,
    read_table,
    records,
)
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_ldp_interface import (
        ShowRouterLdpInterfaceResultWithNulls,
    )


class LdpSubInterface(TypedDict):
    """Family-specific LDP state, timers, and transport address."""

    admin_state: str
    oper_state: str
    hello_factor: int
    hold_time: int
    keepalive_factor: int
    keepalive_time: int
    transport_address: str


class LdpInterfaceEntry(TypedDict):
    """LDP interface state and sub-interfaces."""

    admin_state: str
    oper_state: str
    sub_interfaces: NotRequired[dict[AddressFamily, LdpSubInterface]]


class ShowRouterLdpInterfaceResult(TypedDict):
    """LDP interfaces and reported total."""

    interfaces: dict[InterfaceName, LdpInterfaceEntry]
    total_interfaces: int


def _sub_interfaces(lines: list[str]) -> dict[str, LdpSubInterface]:
    families: dict[str, LdpSubInterface] = {}
    for line in lines:
        row = match_row(
            r"(\S+)\s+([^/\s]+)/([^/\s]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)", line
        )
        if row[1] in families:
            raise ValueError(f"Duplicate LDP sub-interface: {line}")
        families[row[1]] = LdpSubInterface(
            admin_state=row[2],
            oper_state=row[3],
            hello_factor=int(row[4]),
            hold_time=int(row[5]),
            keepalive_factor=int(row[6]),
            keepalive_time=int(row[7]),
            transport_address=row[8],
        )
    return families


@register(OS.NOKIA_SROS, "show router ldp interface")
class ShowRouterLdpInterfaceParser(
    BaseParser[ShowRouterLdpInterfaceResult, "ShowRouterLdpInterfaceResultWithNulls"]
):
    """Parse 'show router ldp interface' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterLdpInterfaceResult:
        """Associate the indented sub-interfaces with their parent interface."""
        _, rows, totals = read_table(
            data_lines(output),
            "LDP Interfaces",
            (
                "Interface Adm/Opr",
                "Sub-Interface(s) Adm/Opr Hello Hold KA KA Transport",
                "Fctr Time Fctr Time Address",
            ),
            r"No\. of Interfaces:\s*(\d+)",
        )
        interfaces: dict[str, LdpInterfaceEntry] = {}
        for line, details in records(rows):
            row = match_row(r"(\S+)\s+([^/\s]+)/([^/\s]+)", line)
            entry = LdpInterfaceEntry(admin_state=row[2], oper_state=row[3])
            if details:
                entry["sub_interfaces"] = _sub_interfaces(details)
            interfaces[interface_name(row, interfaces)] = entry
        return {"interfaces": interfaces, "total_interfaces": int(totals[1])}
