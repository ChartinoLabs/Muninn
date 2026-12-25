"""Parser for 'show router isis interface' on Nokia SR OS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._router_table import (
    data_lines,
    interface_name,
    is_placeholder,
    match_row,
    read_number,
    read_table,
)
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_isis_interface import (
        ShowRouterIsisInterfaceResultWithNulls,
    )


class IsisInterfaceEntry(TypedDict):
    """IS-IS circuit state and metrics by level."""

    level: str
    circuit_id: int
    oper_state: str
    l1_metric: NotRequired[int]
    l2_metric: NotRequired[int]


class IsisInterfaces(TypedDict):
    """Interfaces for one IS-IS instance."""

    interfaces: dict[InterfaceName, IsisInterfaceEntry]
    total_interfaces: int


class ShowRouterIsisInterfaceResult(TypedDict):
    """IS-IS instances by router context."""

    router_contexts: dict[VrfName, dict[IsisInstance, IsisInterfaces]]


@register(OS.NOKIA_SROS, "show router isis interface")
class ShowRouterIsisInterfaceParser(
    BaseParser[ShowRouterIsisInterfaceResult, "ShowRouterIsisInterfaceResultWithNulls"]
):
    """Parse 'show router isis interface' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterIsisInterfaceResult:
        """Read the interface table for the reported router and instance."""
        title, rows, totals = read_table(
            data_lines(output),
            r"Rtr (\S+) ISIS Instance (\S+) Interfaces",
            ("Interface Level CircID Oper State L1/L2 Metric",),
        )
        interfaces: dict[str, IsisInterfaceEntry] = {}
        for line in rows:
            row = match_row(
                r"(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+((?i:n/a)|[^/\s]+)/(\S+)", line
            )
            name = interface_name(row, interfaces)
            entry = IsisInterfaceEntry(
                level=row[2], circuit_id=int(row[3]), oper_state=row[4]
            )
            if not is_placeholder(row[5]):
                entry["l1_metric"] = read_number(row[5], row.string)
            if not is_placeholder(row[6]):
                entry["l2_metric"] = read_number(row[6], row.string)
            interfaces[name] = entry
        instance = IsisInterfaces(
            interfaces=interfaces, total_interfaces=int(totals[1])
        )
        return {"router_contexts": {title[1]: {title[2]: instance}}}
