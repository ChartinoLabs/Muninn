"""Parse NX-OS BGP route-target references by community type and target."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_internal_vrf_route_target import (
        ShowBgpInternalVrfRouteTargetResultWithNulls,
    )

ContextName = Annotated[
    str,
    SchemaDoc(
        "Name of the VRF, VNI or global context that references the route target."
    ),
]
FamilyId = Annotated[
    str, SchemaDoc("BGP address family identifier, such as `BGP_AF_IPv4_UNICAST`.")
]
CommunityType = Annotated[
    str, SchemaDoc("Extended community type, such as `RT` or `EVI-RT EC`.")
]
TargetValue = Annotated[str, SchemaDoc("Route target value, such as `65001:900`.")]


class Member(TypedDict):
    """A referencing VRF, VNI or global context."""

    flags: str


class AddressFamily(TypedDict):
    """References for one BGP address family."""

    refcount: int
    members: NotRequired[dict[ContextName, Member]]


class RouteTarget(TypedDict):
    """Import and export references for a route target."""

    import_refcount: int
    export_refcount: int
    imports: NotRequired[dict[FamilyId, AddressFamily]]
    exports: NotRequired[dict[FamilyId, AddressFamily]]


class ShowBgpInternalVrfRouteTargetResult(TypedDict):
    """Targets grouped by extended community type to avoid RT/EVI-RT collisions."""

    import_walks: int
    prefixes_processed: int
    route_targets: dict[CommunityType, dict[TargetValue, RouteTarget]]


_HEADER = re.compile(r"Import walks/prefixes processed:\s*(\d+)/(\d+)")
_TARGET = re.compile(
    r"Extcommunity:\s*([^:]+):(\S+)\s+\(refcount import/export\s*:\s*(\d+)/(\d+)\)"
)
_FAMILY = re.compile(r"(BGP_AF_\S+)\s+\(refcount\s*:\s*(\d+)\)")
_MEMBER = re.compile(r"([^()\s]+)\s*\(([^()]*)\)\s*")


def _members(line: str, family: AddressFamily) -> None:
    """Read all contexts, including adjacent entries on one line."""
    members = family.setdefault("members", {})
    pos = 0
    while pos < len(line):
        match = _MEMBER.match(line, pos)
        if not match or match[1] in members:
            raise ValueError(f"Invalid or duplicate BGP context in {line}")
        members[match[1]] = Member(flags=match[2].strip())
        pos = match.end()


def _route_target(match: re.Match[str]) -> RouteTarget:
    """Zero references explicitly report an empty list."""
    target = RouteTarget(
        import_refcount=int(match[3]),
        export_refcount=int(match[4]),
    )
    if not target["import_refcount"]:
        target["imports"] = {}
    if not target["export_refcount"]:
        target["exports"] = {}
    return target


def _family(count: int) -> AddressFamily:
    """Create members only for an explicit zero or a printed context."""
    family = AddressFamily(refcount=count)
    if not count:
        family["members"] = {}
    return family


@register(OS.CISCO_NXOS, r"show bgp internal vrf (?P<vrf>\S+) route-target")
class ShowBgpInternalVrfRouteTargetParser(
    BaseParser[
        ShowBgpInternalVrfRouteTargetResult,
        "ShowBgpInternalVrfRouteTargetResultWithNulls",
    ]
):
    """Parse both directions of each extended community."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> ShowBgpInternalVrfRouteTargetResult:
        """Keep the reported counts even when a list is empty."""
        lines = (line.strip() for line in output.splitlines() if line.strip())
        header = _HEADER.fullmatch(next(lines, ""))
        if not header:
            raise ValueError("Missing BGP import statistics")
        targets: dict[str, dict[str, RouteTarget]] = {}
        target: RouteTarget | None = None
        families: dict[str, AddressFamily] | None = None
        family: AddressFamily | None = None
        for line in lines:
            if match := _TARGET.fullmatch(line):
                group = targets.setdefault(match[1], {})
                if match[2] in group:
                    raise ValueError(f"Duplicate route target in {line}")
                target = _route_target(match)
                group[match[2]] = target
                families = None
                family = None
            elif target is not None and line in ("Import list:", "Export list:"):
                families = (
                    target.setdefault("imports", {})
                    if line == "Import list:"
                    else target.setdefault("exports", {})
                )
                family = None
            elif families is not None and (match := _FAMILY.fullmatch(line)):
                if match[1] in families:
                    raise ValueError(f"Duplicate address family in {line}")
                family = _family(int(match[2]))
                families[match[1]] = family
            elif family is not None:
                _members(line, family)
            else:
                raise ValueError(f"Unexpected BGP reference: {line}")
        return ShowBgpInternalVrfRouteTargetResult(
            import_walks=int(header[1]),
            prefixes_processed=int(header[2]),
            route_targets=targets,
        )
