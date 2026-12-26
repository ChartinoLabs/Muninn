"""Parser for 'show chassis fabric plane' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._chassis import PlaneNumber, SlotNumber, blocks, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_fabric_plane import (
        ShowChassisFabricPlaneResultWithNulls,
    )


PfeNumber = Annotated[str, SchemaDoc("Packet forwarding engine number.")]


class FabricFpc(TypedDict):
    """Link status by packet forwarding engine."""

    pfes: dict[PfeNumber, str]


class FabricPlane(TypedDict):
    """Fabric plane state and link status."""

    state: NotRequired[str]
    fpcs: NotRequired[dict[SlotNumber, FabricFpc]]


class ShowChassisFabricPlaneResult(TypedDict):
    """Fabric management state by plane number."""

    planes: dict[PlaneNumber, FabricPlane]


def _plane(number: str, rows: list[str]) -> FabricPlane:
    if not rows or not (state := re.fullmatch(r"Plane state:\s+(.+)", rows[0])):
        raise ValueError(f"Missing plane {number} state: {rows[:1]}")
    entry = FabricPlane()
    if present(state[1]):
        entry["state"] = state[1]
    if len(rows) > 1:
        fpcs: dict[str, FabricFpc] = {}
        for slot, links in blocks(rows[1:], r"FPC (\d+)").items():
            pfes: dict[str, str] = {}
            for row in links:
                match = re.fullmatch(r"PFE (\d+)\s*:\s*(.+)", row)
                if not match:
                    raise ValueError(f"Invalid PFE: {row}")
                check_new(pfes, match[1], row)
                if present(match[2]):
                    pfes[match[1]] = match[2]
            fpcs[slot] = {"pfes": pfes}
        entry["fpcs"] = fpcs
    return entry


@register(OS.JUNIPER_JUNOS, "show chassis fabric plane")
class ShowChassisFabricPlaneParser(
    BaseParser[ShowChassisFabricPlaneResult, "ShowChassisFabricPlaneResultWithNulls"]
):
    """Parse 'show chassis fabric plane' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowChassisFabricPlaneResult:
        """Parse the CLI output."""
        rows = lines(output, cls.command)
        if rows and rows[0] == "Fabric management PLANE state":
            rows.pop(0)
        grouped = blocks(rows, r"Plane (\d+)")
        return {"planes": {key: _plane(key, rows) for key, rows in grouped.items()}}
