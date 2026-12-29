"""Parse HP Comware 'display lldp neighbor-information list' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import insert, lines, port
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_lldp_neighbor_information_list import (
        DisplayLldpNeighborInformationListResultWithNulls,
    )


ChassisId = Annotated[str, SchemaDoc("Advertised chassis ID.")]


class Neighbor(TypedDict):
    """Neighbor port and optional system name."""

    port_id: str
    system_name: NotRequired[str]


class DisplayLldpNeighborInformationListResult(TypedDict):
    """Neighbors by local port, chassis ID, and remote port."""

    neighbors: dict[LocalInterface, dict[ChassisId, dict[PortId, Neighbor]]]


_FIRST = "System Name Local Interface Chassis ID Port ID"
_LAST = "Local Interface Chassis ID Port ID System Name"


def _heading(rows: list[str]) -> tuple[bool, list[int]]:
    if rows[0].strip().startswith("Chassis ID :"):
        for prefix in ("Chassis ID : *", "#", "Default"):
            if not rows or not rows[0].strip().startswith(prefix):
                raise ValueError(f"Invalid LLDP legend: {rows[:1]}")
            rows.pop(0)
    if len(rows) < 2 or " ".join(rows[0].split()) not in (_FIRST, _LAST):
        raise ValueError(f"Invalid LLDP table: {rows[:1]}")
    heading = rows.pop(0)
    starts = sorted(
        heading.index(label)
        for label in ("System Name", "Local Interface", "Chassis ID", "Port ID")
    )
    return " ".join(heading.split()) == _FIRST, starts


def _neighbor(row: str, first: bool, starts: list[int]) -> list[str]:
    if first:
        system = row[: starts[1]].strip()
        fields = row[starts[1] :].split(maxsplit=2)
        if len(fields) != 3 or not INTERFACE_NAME_RE.fullmatch(fields[0]):
            # An overlong first column can push the other columns right.
            parts = row.split(maxsplit=3)
            if len(parts) != 4:
                raise ValueError(f"Invalid LLDP neighbor: {row}")
            system, *fields = parts
        local, chassis, remote = fields
    else:
        parts = row.split(maxsplit=2)
        if len(parts) != 3:
            raise ValueError(f"Invalid LLDP neighbor: {row}")
        local, chassis, tail = parts
        # The advertised port ID can contain spaces, as in "Port 1".
        if row[starts[3] - 1 : starts[3]].isspace() and row[starts[3] :].strip():
            remote, system = (
                row[starts[2] : starts[3]].strip(),
                row[starts[3] :].strip(),
            )
        else:
            remote, _, system = tail.partition("  ")
            system = system.strip()
    if not populated(remote) or not populated(chassis):
        raise ValueError(f"Invalid LLDP neighbor: {row}")
    return [system, port(local, row), chassis, remote, row]


def _neighbors(rows: list[str], first: bool, starts: list[int]) -> list[list[str]]:
    result: list[list[str]] = []
    width = starts[1] - starts[0] - 1
    for index, row in enumerate(rows):
        if (
            first
            and len(row.split()) == 1
            and len(row.strip()) >= width
            and index + 1 < len(rows)
            and rows[index + 1][: starts[1]].isspace()
        ):
            rows[index + 1] = row.strip() + " " + rows[index + 1].lstrip()
            continue
        if first and result and len(row.split()) == 1 and len(result[-1][0]) == width:
            result[-1][0] += row.strip()
        else:
            result.append(_neighbor(row, first, starts))
    return result


@register(OS.HP_COMWARE, "display lldp neighbor-information list")
class DisplayLldpNeighborInformationListParser(
    BaseParser[
        DisplayLldpNeighborInformationListResult,
        "DisplayLldpNeighborInformationListResultWithNulls",
    ]
):
    """Parse 'display lldp neighbor-information list'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> DisplayLldpNeighborInformationListResult:
        """Parse the output of 'display lldp neighbor-information list'."""
        rows = lines(output, aligned=True)
        first, starts = _heading(rows)
        result = DisplayLldpNeighborInformationListResult(neighbors={})
        for system, local, chassis, remote, row in _neighbors(rows, first, starts):
            remote = canonical_interface_name(remote, os=OS.HP_COMWARE)
            entry = Neighbor(port_id=remote)
            if populated(system):
                entry["system_name"] = system
            neighbors = (
                result["neighbors"].setdefault(local, {}).setdefault(chassis, {})
            )
            insert(neighbors, remote, entry, row)
        return result
