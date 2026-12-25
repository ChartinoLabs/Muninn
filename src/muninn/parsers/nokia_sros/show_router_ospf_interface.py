"""Parser for 'show router ospf interface' on Nokia SR OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._router_table import (
    data_lines,
    interface_name,
    match_row,
    read_table,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, OspfProcessId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_ospf_interface import (
        ShowRouterOspfInterfaceResultWithNulls,
    )


class OspfInterfaceEntry(TypedDict):
    """OSPF area, designated routers, and interface states."""

    area_id: str
    designated_router: str
    backup_designated_router: str
    admin_state: str
    oper_state: str


class OspfInterfaces(TypedDict):
    """Interface table for an OSPF instance."""

    protocol: str
    interfaces: dict[InterfaceName, OspfInterfaceEntry]
    total_interfaces: int


class ShowRouterOspfInterfaceResult(TypedDict):
    """OSPF instances by router context."""

    router_contexts: dict[VrfName, dict[OspfProcessId, OspfInterfaces]]


@register(OS.NOKIA_SROS, "show router ospf interface")
class ShowRouterOspfInterfaceParser(
    BaseParser[ShowRouterOspfInterfaceResult, "ShowRouterOspfInterfaceResultWithNulls"]
):
    """Parse 'show router ospf interface' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterOspfInterfaceResult:
        """Read the instance heading, interface rows, and reported count."""
        title, rows, totals = read_table(
            data_lines(output),
            r"Rtr (\S+) (OSPF\S+) Instance (\S+) Interfaces",
            ("If Name Area Id Designated Rtr Bkup Desig Rtr Adm Oper",),
            r"No\. of OSPF Interfaces:\s*(\d+)",
        )
        interfaces: dict[str, OspfInterfaceEntry] = {}
        for line in rows:
            row = match_row(
                rf"(\S+)\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
                rf"({IPV4_ADDRESS})\s+(\S+)\s+(\S+)",
                line,
            )
            interfaces[interface_name(row, interfaces)] = OspfInterfaceEntry(
                area_id=row[2],
                designated_router=row[3],
                backup_designated_router=row[4],
                admin_state=row[5],
                oper_state=row[6],
            )
        instance = OspfInterfaces(
            protocol=title[2], interfaces=interfaces, total_interfaces=int(totals[1])
        )
        return {"router_contexts": {title[1]: {title[3]: instance}}}
