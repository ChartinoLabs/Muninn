"""Parser for 'show router rsvp interface' on Nokia SR OS."""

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
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_rsvp_interface import (
        ShowRouterRsvpInterfaceResultWithNulls,
    )


class RsvpInterfaceEntry(TypedDict):
    """RSVP session and bandwidth counters where available."""

    total_sessions: NotRequired[int]
    active_sessions: NotRequired[int]
    total_bandwidth_mbps: NotRequired[int]
    reserved_bandwidth_mbps: NotRequired[int]
    admin_state: str
    oper_state: str


class ShowRouterRsvpInterfaceResult(TypedDict):
    """RSVP interface table and reported total."""

    interfaces: dict[InterfaceName, RsvpInterfaceEntry]
    total_interfaces: int


@register(OS.NOKIA_SROS, "show router rsvp interface")
class ShowRouterRsvpInterfaceParser(
    BaseParser[ShowRouterRsvpInterfaceResult, "ShowRouterRsvpInterfaceResultWithNulls"]
):
    """Parse 'show router rsvp interface' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterRsvpInterfaceResult:
        """Read session and bandwidth columns independently of interface state."""
        _, rows, totals = read_table(
            data_lines(output),
            "RSVP Interfaces",
            (
                "Interface Total Active Total BW Resv BW Adm Opr",
                "Sessions Sessions (Mbps) (Mbps)",
            ),
        )
        interfaces: dict[str, RsvpInterfaceEntry] = {}
        for line in rows:
            row = match_row(
                r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line
            )
            entry = RsvpInterfaceEntry(admin_state=row[6], oper_state=row[7])
            if not is_placeholder(row[2]):
                entry["total_sessions"] = read_number(row[2], row.string)
            if not is_placeholder(row[3]):
                entry["active_sessions"] = read_number(row[3], row.string)
            if not is_placeholder(row[4]):
                entry["total_bandwidth_mbps"] = read_number(row[4], row.string)
            if not is_placeholder(row[5]):
                entry["reserved_bandwidth_mbps"] = read_number(row[5], row.string)
            interfaces[interface_name(row, interfaces)] = entry
        return {"interfaces": interfaces, "total_interfaces": int(totals[1])}
