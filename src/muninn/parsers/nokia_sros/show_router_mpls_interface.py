"""Parser for 'show router mpls interface' on Nokia SR OS."""

import re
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
    records,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_mpls_interface import (
        ShowRouterMplsInterfaceResultWithNulls,
    )


class MplsInterfaceEntry(TypedDict):
    """MPLS interface states and traffic engineering settings."""

    port_id: str
    admin_state: str
    oper_state_v4: str
    oper_state_v6: str
    te_metric: NotRequired[int]
    admin_groups: NotRequired[list[str]]
    srlg_groups: NotRequired[list[str]]


class ShowRouterMplsInterfaceResult(TypedDict):
    """MPLS interfaces and reported total."""

    interfaces: dict[InterfaceName, MplsInterfaceEntry]
    total_interfaces: int


def _read_groups(entry: MplsInterfaceEntry, lines: list[str]) -> None:
    groups: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in lines:
        heading = re.fullmatch(r"\s+(Admin|SRLG) Groups\s+(\S+)", line)
        if heading:
            if heading[1] in groups:
                raise ValueError(f"Duplicate group heading: {line}")
            current = groups[heading[1]] = []
            if not is_placeholder(heading[2]):
                current.append(heading[2])
        elif current and re.fullmatch(r"\s+\S+", line):
            value = line.strip()
            if value in current or is_placeholder(value):
                raise ValueError(f"Invalid or duplicate MPLS group: {line}")
            current.append(value)
        else:
            raise ValueError(f"Unexpected MPLS group: {line}")
    if groups.get("Admin"):
        entry["admin_groups"] = groups["Admin"]
    if groups.get("SRLG"):
        entry["srlg_groups"] = groups["SRLG"]


@register(OS.NOKIA_SROS, "show router mpls interface")
class ShowRouterMplsInterfaceParser(
    BaseParser[ShowRouterMplsInterfaceResult, "ShowRouterMplsInterfaceResultWithNulls"]
):
    """Parse 'show router mpls interface' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterMplsInterfaceResult:
        """Read MPLS states and multiline group memberships."""
        _, rows, totals = read_table(
            data_lines(output),
            "MPLS Interfaces",
            ("Interface Port-id Adm Opr(V4/V6) TE-", "metric"),
        )
        interfaces: dict[str, MplsInterfaceEntry] = {}
        for line, details in records(rows):
            row = match_row(
                r"(\S+)\s+(\S+)\s+(\S+)\s+([^/\s]+)/([^/\s]+)\s+(\S+)", line
            )
            entry = MplsInterfaceEntry(
                port_id=row[2],
                admin_state=row[3],
                oper_state_v4=row[4],
                oper_state_v6=row[5],
            )
            if not is_placeholder(row[6]):
                entry["te_metric"] = read_number(row[6], row.string)
            _read_groups(entry, details)
            interfaces[interface_name(row, interfaces)] = entry
        return {"interfaces": interfaces, "total_interfaces": int(totals[1])}
