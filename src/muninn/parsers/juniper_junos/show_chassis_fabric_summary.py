"""Parser for 'show chassis fabric summary' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._chassis import PlaneNumber, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_fabric_summary import (
        ShowChassisFabricSummaryResultWithNulls,
    )


class FabricPlane(TypedDict):
    """State and reported uptime of a fabric plane."""

    state: NotRequired[str]
    uptime: NotRequired[str]


class ShowChassisFabricSummaryResult(TypedDict):
    """Fabric summary by plane number."""

    planes: dict[PlaneNumber, FabricPlane]


@register(OS.JUNIPER_JUNOS, "show chassis fabric summary")
class ShowChassisFabricSummaryParser(
    BaseParser[
        ShowChassisFabricSummaryResult, "ShowChassisFabricSummaryResultWithNulls"
    ]
):
    """Parse 'show chassis fabric summary' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowChassisFabricSummaryResult:
        """Parse the CLI output."""
        planes: dict[str, FabricPlane] = {}
        for row in lines(output, cls.command):
            if " ".join(row.split()) == "Plane State Uptime":
                continue
            match = re.fullmatch(
                r"(\d+)\s+(.+?)(?:(?:\s{2,}|\s(?=\d+\s))(.+))?", row.strip()
            )
            if not match:
                raise ValueError(f"Invalid fabric plane: {row}")
            check_new(planes, match[1], row)
            entry = planes[match[1]] = FabricPlane()
            if present(match[2]):
                entry["state"] = match[2]
            if match[3] and present(match[3]):
                entry["uptime"] = match[3]
        if not planes:
            raise ValueError("No fabric planes found")
        return {"planes": planes}
