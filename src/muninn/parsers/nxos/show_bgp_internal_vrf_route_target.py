"""Parse NX-OS BGP route-target references by community type and target."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class Member(TypedDict):
    """A referencing VRF, VNI or global context."""

    flags: str


class AddressFamily(TypedDict):
    """References for one BGP address family."""

    refcount: int
    members: dict[str, Member]


class RouteTarget(TypedDict):
    """Import and export references for a route target."""

    import_refcount: int
    export_refcount: int
    imports: dict[str, AddressFamily]
    exports: dict[str, AddressFamily]


class ShowBgpInternalVrfRouteTargetResult(TypedDict):
    """Targets grouped by extended community type to avoid RT/EVI-RT collisions."""

    import_walks: int
    prefixes_processed: int
    route_targets: dict[str, dict[str, RouteTarget]]


_HEADER = re.compile(r"Import walks/prefixes processed:\s*(\d+)/(\d+)")
_TARGET = re.compile(
    r"Extcommunity:\s*([^:]+):(\S+)\s+\(refcount import/export\s*:\s*(\d+)/(\d+)\)"
)
_FAMILY = re.compile(r"(BGP_AF_\S+)\s+\(refcount\s*:\s*(\d+)\)")
_MEMBER = re.compile(r"([^()\s]+)\s*\(([^()]*)\)\s*")


def _members(line: str, family: AddressFamily) -> None:
    """Read all contexts, including adjacent entries on one line."""
    pos = 0
    while pos < len(line):
        match = _MEMBER.match(line, pos)
        if not match or match[1] in family["members"]:
            raise ValueError(f"Invalid or duplicate BGP context in {line}")
        family["members"][match[1]] = Member(flags=match[2].strip())
        pos = match.end()


@register(OS.CISCO_NXOS, r"show bgp internal vrf (?P<vrf>\S+) route-target")
class ShowBgpInternalVrfRouteTargetParser(
    BaseParser[ShowBgpInternalVrfRouteTargetResult]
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
                target = RouteTarget(
                    import_refcount=int(match[3]),
                    export_refcount=int(match[4]),
                    imports={},
                    exports={},
                )
                group[match[2]] = target
                families = None
                family = None
            elif target is not None and line in ("Import list:", "Export list:"):
                families = (
                    target["imports"] if line == "Import list:" else target["exports"]
                )
                family = None
            elif families is not None and (match := _FAMILY.fullmatch(line)):
                if match[1] in families:
                    raise ValueError(f"Duplicate address family in {line}")
                family = AddressFamily(refcount=int(match[2]), members={})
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
