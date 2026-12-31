"""Parse 'show interface summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    cells,
    interface,
    lines,
    match,
    number_or_text,
    put,
    settings,
    split_at,
    table,
    yes_no,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_interface_summary import (
        ShowInterfaceSummaryResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """Physical assignment, address, and interface roles."""

    port: int | str
    vlan_id: int | str
    ip_address: str
    type: str
    ap_manager: bool
    guest: bool


class ShowInterfaceSummaryResult(TypedDict):
    """Controller interfaces by name."""

    number_of_interfaces: NotRequired[int]
    interfaces: dict[InterfaceName, Interface]


_COLUMNS: tuple[Field, ...] = (
    ("port", number_or_text),
    ("vlan_id", number_or_text),
    "ip_address",
    "type",
    ("ap_manager", yes_no),
    ("guest", yes_no),
)


@register(OS.CISCO_AIREOS, "show interface summary")
class ShowInterfaceSummaryParser(
    BaseParser[ShowInterfaceSummaryResult, "ShowInterfaceSummaryResultWithNulls"]
):
    """Parse 'show interface summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceSummaryResult:
        """Read interfaces and keep named ports and VLANs."""
        before, rows = split_at(lines(output), "Interface Name")
        result = settings(
            before, {"Number of Interfaces": ("number_of_interfaces", int)}
        )
        interfaces: dict[str, Interface] = {}
        for row in table(
            rows,
            "Interface Name Port Vlan Id IP Address Type Ap Mgr Guest",
            wrap_names=True,
            empty=result.get("number_of_interfaces") == 0,
        ):
            entry = match(
                r"(.+?)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
                row,
                divider=rows[1],
            )
            values = cells(row, _COLUMNS, entry.groups()[1:])
            put(interfaces, interface(entry[1]), cast(Interface, values), row)
        result["interfaces"] = interfaces
        return cast(ShowInterfaceSummaryResult, result)
