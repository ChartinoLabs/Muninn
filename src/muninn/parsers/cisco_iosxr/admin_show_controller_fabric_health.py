"""Parse IOS-XR admin show controller fabric health."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, fields, placeholder, without_prompt
from ._system_tables import integers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_controller_fabric_health import (
        AdminShowControllerFabricHealthResultWithNulls,
    )


RackId = Annotated[str, SchemaDoc("Fabric rack ID.")]
PlaneId = Annotated[str, SchemaDoc("Fabric plane ID.")]


class CollaboratorState(TypedDict):
    """FSDB and switch fabric element status."""

    fsdb_aggregator: str
    fsdb_status: dict[RackId, str]
    sfe_status: dict[NodeLocation, str]


class AsicCounts(TypedDict, total=False):
    """ASIC totals and availability."""

    total: int
    up: int
    down: int


class PlaneCounts(TypedDict, total=False):
    """Plane counts by state."""

    up: int
    mcast_down: int
    down: int
    admin_down: int


class RouterPlane(TypedDict, total=False):
    """Router-wide health of one plane."""

    admin_state: str
    plane_state: str
    racks_in_issue: int
    data_drop_error: str


class RouterHealth(TypedDict):
    """Rack, plane, and ASIC counts across the router."""

    total_racks: NotRequired[int]
    lcc_racks: NotRequired[int]
    fcc_racks: NotRequired[int]
    plane_counts: PlaneCounts
    sfe_asics: AsicCounts
    fia_asics: AsicCounts
    planes: dict[PlaneId, RouterPlane]


class RackPlane(TypedDict, total=False):
    """Reachability within a rack."""

    plane_state: str
    sfe_asics: AsicCounts
    reachable_fab_ids: int


class RackHealth(TypedDict):
    """ASIC and plane totals within one rack."""

    type: str
    sfe_asics: AsicCounts
    fia_asics: AsicCounts
    plane_counts: PlaneCounts
    valid_fab_ids: NotRequired[int]
    planes: dict[PlaneId, RackPlane]


class AdminShowControllerFabricHealthResult(TypedDict):
    """Fabric system health by process, router, and rack."""

    collaborator_process_state: CollaboratorState
    router_health: RouterHealth
    rack_health: NotRequired[dict[RackId, RackHealth]]


def _statuses(lines: Lines, heading: str, label: str) -> dict[str, str]:
    lines.require(r"[+-]+")
    ids = lines.require(rf"\|{heading}\s*\|(.+)\|")
    lines.require(r"[+-]+")
    row = lines.require(rf"\|{label}\s*\|(.+)\|")
    lines.require(r"[+-]+")
    keys = [key.strip() for key in ids[1].split("|")]
    if len(set(keys)) != len(keys) or not all(keys):
        raise ValueError(ids[0])
    values = row[1].split("|")
    if len(keys) != len(values):
        raise ValueError(row[0])
    result: dict[str, str] = {}
    for key, value in zip(keys, values, strict=True):
        if value.strip() and not placeholder(value.strip()):
            result[key] = value.strip()
    return result


def _processes(lines: Lines) -> CollaboratorState:
    lines.require("Fabric System Health")
    lines.require("-+")
    lines.require("Flags: .+")
    for flag in ("L", "F", "V"):
        lines.require(rf"{flag} - .+")
    lines.require("Collaborator Process State:")
    lines.require("-+")
    return CollaboratorState(
        fsdb_aggregator=lines.require(r"FSDB Aggregator:\s+(.+)")[1],
        fsdb_status=_statuses(lines, "Rack id", "FSDB status"),
        sfe_status=_statuses(lines, "FC Location", "SFE status"),
    )


def _asics(value: str, row: str) -> AsicCounts:
    total, up, down = value.lower().replace("n/a", "-").split("/")
    return cast(AsicCounts, integers(row, total=total, up=up, down=down))


def _counts(value: str, row: str) -> PlaneCounts:
    up, mcast, down, *admin = value.lower().replace("n/a", "-").split("/")
    return cast(
        PlaneCounts,
        integers(
            row,
            up=up,
            mcast_down=mcast,
            down=down,
            admin_down=admin[0] if admin else "",
        ),
    )


_COUNT = r"(?i:\d+|-{1,2}|n/a|unknown|none)"
_TRIPLE = rf"({_COUNT}/{_COUNT}/{_COUNT})"
_FOUR = rf"({_COUNT}/{_COUNT}/{_COUNT}/{_COUNT})"
_ROUTER_PLANE = (
    r"\d+\s+(?P<admin_state>\S+)\s+(?P<plane_state>\S+)\s+(?P<n_racks_in_issue>\S+)"
    r"(?:\s+(?P<data_drop_error>.+))?",
)


def _router(lines: Lines) -> RouterHealth:
    lines.require("Router Health:")
    lines.require("-+")
    lines.require(r"Rack\s+Planes\s+SFE Asics\s+Fia Asics")
    lines.require(r"T/L/F\s+U/M/D/A\s+T/U/D\s+T/U/D")
    lines.require("-+")
    counts = lines.require(rf"{_TRIPLE}\s+{_FOUR}\s+{_TRIPLE}\s+{_TRIPLE}")
    total, lcc, fcc = counts[1].lower().replace("n/a", "-").split("/")
    lines.require(r"Plane\s+Admin\s+Plane\s+Racks\s+Data")
    lines.require(r"id\s+state\s+state\s+in issue\s+drop/error")
    lines.require("-+")
    planes: dict[str, RouterPlane] = {}
    while not lines.take("-+"):
        row = lines.require(r"(\d+)\s+(.+)")
        check_new(planes, row[1], row[0])
        plane = RouterPlane()
        if not fields(plane, row[0], _ROUTER_PLANE):
            raise ValueError(row[0])
        planes[row[1]] = plane
    if not planes:
        raise ValueError("Missing router planes")
    result = RouterHealth(
        plane_counts=_counts(counts[2], counts[0]),
        sfe_asics=_asics(counts[3], counts[0]),
        fia_asics=_asics(counts[4], counts[0]),
        planes=planes,
    )
    cast(dict[str, object], result).update(
        integers(counts[0], total_racks=total, lcc_racks=lcc, fcc_racks=fcc)
    )
    return result


def _rack(lines: Lines, rack_type: str) -> RackHealth:
    lines.require(r"SFE Asics\s+FIA Asics\s+Planes\s+Valid")
    lines.require(r"T/U/D\s+T/U/D\s+U/M/D\s+fab ids")
    lines.require("-+")
    counts = lines.require(rf"{_TRIPLE}\s+{_TRIPLE}\s+{_TRIPLE}(?:\s+(\S+))?")
    lines.require(r"Plane\s+Plane\s+SFE Asics\s+Fab ids")
    lines.require(r"id\s+state\s+T/U/D\s+Reachable")
    lines.require("-+")
    planes: dict[str, RackPlane] = {}
    while not lines.take("-+"):
        row = lines.require(rf"(\d+)\s+(\S+)\s+{_TRIPLE}(?:\s+(\S+))?")
        check_new(planes, row[1], row[0])
        plane = RackPlane(sfe_asics=_asics(row[3], row[0]))
        if not placeholder(row[2]):
            plane["plane_state"] = row[2]
        cast(dict[str, object], plane).update(
            integers(row[0], reachable_fab_ids=row[4] or "")
        )
        planes[row[1]] = plane
    if not planes:
        raise ValueError("Missing rack planes")
    result = RackHealth(
        type=rack_type,
        sfe_asics=_asics(counts[1], counts[0]),
        fia_asics=_asics(counts[2], counts[0]),
        plane_counts=_counts(counts[3], counts[0]),
        planes=planes,
    )
    cast(dict[str, object], result).update(
        integers(counts[0], valid_fab_ids=counts[4] or "")
    )
    return result


@register(OS.CISCO_IOSXR, "admin show controller fabric health")
class AdminShowControllerFabricHealthParser(
    BaseParser[
        AdminShowControllerFabricHealthResult,
        "AdminShowControllerFabricHealthResultWithNulls",
    ]
):
    """Parse admin show controller fabric health."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> AdminShowControllerFabricHealthResult:
        """Read admin show controller fabric health output."""
        output = re.sub(r"^\s*(?:\S*#\s*)?admin\s+(?=show )", "", output, count=1)
        lines = Lines(without_prompt(output))
        processes = _processes(lines)
        router = _router(lines)
        if not lines.line:
            return AdminShowControllerFabricHealthResult(
                collaborator_process_state=processes, router_health=router
            )
        lines.require("Rack Health:")
        lines.require("-+")
        racks: dict[str, RackHealth] = {}
        while lines.line:
            row = lines.require(r"Rack:\s+(\S+), Type:\s+(.+)")
            check_new(racks, row[1], row[0])
            racks[row[1]] = _rack(lines, row[2])
        if not racks:
            raise ValueError("Missing rack health")
        return AdminShowControllerFabricHealthResult(
            collaborator_process_state=processes,
            router_health=router,
            rack_health=racks,
        )
