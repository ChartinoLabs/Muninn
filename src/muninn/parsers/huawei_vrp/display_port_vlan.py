"""Parse Huawei VRP 'display port vlan' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.huawei_vrp._vrp_fields import (
    columns,
    count,
    insert,
    lines,
    port_name,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_port_vlan import DisplayPortVlanResultWithNulls


class Port(TypedDict, total=False):
    """Port link mode and VLANs, retaining the printed ranges."""

    link_type: str
    pvid: int
    trunk_vlans: list[str]


class DisplayPortVlanResult(TypedDict):
    """Port VLAN settings by interface."""

    interfaces: dict[InterfaceName, Port]


def _vlans(line: str) -> list[str]:
    values = line.split()
    if not all(re.fullmatch(r"\d+(?:-\d+)?", item) for item in values):
        raise ValueError(f"Invalid trunk VLAN list: {line}")
    return values


@register(OS.HUAWEI_VRP, "display port vlan")
class DisplayPortVlanParser(
    BaseParser[DisplayPortVlanResult, "DisplayPortVlanResultWithNulls"]
):
    """Parse 'display port vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayPortVlanResult:
        """Parse the output of 'display port vlan'."""
        rows = unwrap_names(lines(output, aligned=True))
        if (
            len(rows) < 2
            or " ".join(rows[0].split()) != "Port Link Type PVID Trunk VLAN List"
        ):
            raise ValueError(f"Invalid port VLAN table: {rows[:2]}")
        result = DisplayPortVlanResult(interfaces={})
        entry = None
        heading = (
            rows[0]
            .replace("Link Type", "Link_Type")
            .replace("Trunk VLAN List", "Trunk_VLAN_List")
        )
        for row in rows[1:]:
            if (
                entry is not None
                and "trunk_vlans" in entry
                and row[0].isspace()
                and re.match(r"^\d+(?:-|\s|$)", row.lstrip())
            ):
                entry["trunk_vlans"].extend(_vlans(row))
                continue
            parts = row.split(None, 3)
            # A missing link type or PVID leaves the trunk list aligned.
            cells = columns(row, heading)
            if (
                len(parts) > 1
                and len(parts[0]) < heading.index("Link")
                and (not cells[1] or not cells[2])
                and " " not in cells[1]
            ):
                parts = cells
            if len(parts) == 3:
                parts.append("")
            if len(parts) != 4 or " " in parts[1]:
                raise ValueError(f"Invalid port row: {row}")
            name, kind, pvid, trunk = parts
            entry = Port()
            if populated(kind):
                entry["link_type"] = kind
            if (number := count(pvid, row)) is not None:
                entry["pvid"] = number
            if populated(trunk):
                entry["trunk_vlans"] = _vlans(trunk)
            insert(result["interfaces"], port_name(name, row), entry, row)
        return result
