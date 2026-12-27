"""Parse IOS-XE FNF attachment points."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, Asic, report, table, values
from ._fields import add, blocks, is_placeholder, labeled_fields, named_blocks
from ._security import PLACEHOLDER
from ._timing import interface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_attach_points_dump import (
        ShowPlatformSoftwareFedFnfAttachPointsDumpResultWithNulls,
    )

PointId = Annotated[
    str, SchemaDoc("Attachment handle or numeric ID in the third column.")
]
MonitorSlot = Annotated[str, SchemaDoc("Monitor slot number.")]


class Slot(TypedDict, total=False):
    """Monitor type, features, and sub-traffic filter."""

    handle: str
    type: str
    type_name: str
    features: str
    sub_traffic_filter: str


class Point(TypedDict, total=False):
    """Interface attachment with monitor slots or ASIC object IDs."""

    interface: str
    direction: str
    traffic: str
    iif: str
    monitors: dict[MonitorSlot, Slot]
    leading_ids: list[str]
    status: str
    asics: dict[Asic, "Objects"]


class Objects(TypedDict, total=False):
    """ASIC object identifiers."""

    fp_oid: str
    acl_oid: str
    rh_oid: str


class ShowPlatformSoftwareFedFnfAttachPointsDumpResult(TypedDict):
    """FNF attachment points by ID."""

    attach_points: dict[PointId, Point]


_POINT = (
    rf"ap\(({HEX})\) iif\((?P<iif>{HEX}|{PLACEHOLDER})\) "
    r"ifname\((?P<interface>[^)]*)\) "
    r"traffic\((?P<traffic>[^)]*)\) direction\((?P<direction>[^)]*)\) (.+)"
)
_SLOT = (
    rf"monitor(\d+)\((?P<handle>{HEX}|\(nil\)|{PLACEHOLDER})\) "
    rf"monitor\1_type\((?P<type>\d+|{PLACEHOLDER}), (?P<type_name>[^)]+)\) "
    r"features\1\((?P<features>\S+?)\)(?: |$)"
)
_FILTER = r"sub_traffic_filter\[(\d+)\]=(\S+)(?: |$)"
_TABLE = (
    r"\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(?P<direction>[^|]*?)\s*\|"
    r"\s*(?P<interface>[^|\s]*)\s*\|\s*(?P<traffic>[^|]*?)\s*\|\s*(?P<status>[^|]*?)\s*\|"
)


def _point(row: re.Match[str]) -> Point:
    point = cast(Point, values(row))
    if "interface" in point:
        point["interface"] = interface(point["interface"])
    return point


def _slots(line: str) -> dict[str, Slot]:
    slots: dict[str, Slot] = {}
    rest = line
    while row := re.match(_SLOT, rest):
        slot = cast(Slot, values(row))
        if slot.get("handle") == "(nil)":
            del slot["handle"]
        if slot.get("type_name") == "NULL":
            del slot["type_name"]
        add(slots, row[1], slot, line)
        rest = rest[row.end() :]
    while match := re.match(_FILTER, rest):
        if match[1] not in slots or "sub_traffic_filter" in slots[match[1]]:
            raise ValueError(f"Unexpected monitor filter: {line}")
        if not is_placeholder(match[2]):
            slots[match[1]]["sub_traffic_filter"] = match[2]
        rest = rest[match.end() :]
    if rest or not slots:
        raise ValueError(f"Invalid monitor slots: {line}")
    return slots


def _objects(body: list[str]) -> dict[str, Objects]:
    result: dict[str, Objects] = {}
    labels = {name: name for name in ("fp_oid", "acl_oid", "rh_oid")}
    for asic, rows in named_blocks(body, re.compile(r"Asic:\s+(\d+)")).items():
        result[asic] = cast(Objects, labeled_fields(rows, labels))
    return result


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf attach-points-dump",
    doc_template="show platform software fed switch <switch> fnf attach-points-dump",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) fnf attach-points-dump",
    doc_template="show platform software fed <mode> fnf attach-points-dump",
)
class ShowPlatformSoftwareFedFnfAttachPointsDumpParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfAttachPointsDumpResult,
        "ShowPlatformSoftwareFedFnfAttachPointsDumpResultWithNulls",
    ]
):
    """Parse FNF attachment points."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfAttachPointsDumpResult:
        """Read FNF attachment points."""
        lines = report(output)
        result = ShowPlatformSoftwareFedFnfAttachPointsDumpResult(attach_points={})
        if lines.take("FNF Attach Points"):
            for row in table(lines, _POINT):
                point = _point(row)
                point["monitors"] = _slots(row[6])
                add(result["attach_points"], row[1], point, row[0])
        else:
            for row, body in blocks(list(lines.rows), _TABLE):
                point = _point(row)
                point["leading_ids"] = [row[1], row[2]]
                if body:
                    point["asics"] = _objects(body)
                add(result["attach_points"], row[3], point, row[0])
        return result
