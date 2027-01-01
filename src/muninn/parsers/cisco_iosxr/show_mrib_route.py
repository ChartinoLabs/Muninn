"""Parse IOS-XR `show mrib route`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, NodeLocation, SchemaDoc
from muninn.tags import ParserTag

from ._multicast import XR_INTERFACE, blocks, interface, labels, present

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mrib_route import ResultWithNulls

GroupPrefix = Annotated[str, SchemaDoc("Multicast group address or prefix.")]
MulticastSource = Annotated[
    str, SchemaDoc("Multicast source address or `*` for any source.")
]


class PathState(TypedDict):
    """Interface forwarding state."""

    flags: NotRequired[list[str]]
    uptime: str


class Path(TypedDict, total=False):
    """Unlocated path state and any location-specific states."""

    flags: list[str]
    uptime: str
    locations: dict[NodeLocation, PathState]


class Route(TypedDict):
    """MRIB entry."""

    flags: NotRequired[list[str]]
    rpf_neighbor: NotRequired[str]
    mvpn_tid: NotRequired[str]
    mvpn_remote_tid: NotRequired[str]
    mvpn_payload: NotRequired[list[str]]
    mdt_ifh: NotRequired[str]
    uptime: NotRequired[str]
    incoming_interfaces: NotRequired[dict[InterfaceName, Path]]
    outgoing_interfaces: NotRequired[dict[InterfaceName, Path]]


class Result(TypedDict):
    """Routes by group and source."""

    groups: dict[GroupPrefix, dict[MulticastSource, Route]]


_HEADER = r"\(\s*([^,\s]+)\s*,\s*([^\s)]+)\s*\)(?: RPF nbr: (\S+))? Flags: (.+)"
_PATH = re.compile(r"(\S+)(?: \((\S+)\))? Flags: ([^,]+), Up: (\S+)")


def _rows(output: str) -> list[str]:
    """Reassemble wrapped route headers, payloads and interface flags."""
    rows: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if rows and raw[:1].isspace() and _continues(rows[-1], line):
            rows[-1] += " " + line
        elif rows and _waiting_for_flags(rows[-1], line):
            # A route tuple and its flags can be separated by informational text.
            continue
        else:
            rows.append(line)
    return rows


def _waiting_for_flags(previous: str, line: str) -> bool:
    if not previous.startswith("(") or "Flags:" in previous or ")" not in previous:
        return False
    return (
        not line.startswith(("(", "RPF nbr:", "Up:"))
        and "Flags:" not in line
        and not line.endswith(" Interface List")
    )


def _continues(previous: str, line: str) -> bool:
    if previous.startswith("(") and "Flags:" not in previous:
        return line.startswith(("RPF nbr:", "Flags:")) or previous.endswith(",")
    if previous.endswith(",") and line.startswith("Up:"):
        return True
    if "Flags:" not in previous and not previous.startswith("MVPN Payload:"):
        return False
    if "Up:" in previous or line.endswith(" Interface List"):
        return False
    return bool(re.fullmatch(r"[A-Z][\w-]*(?:\s+[A-Z][\w-]*)*(?:, Up: \S+)?", line))


def _add_path(paths: dict[str, Path], match: re.Match[str]) -> Path | PathState:
    name = interface(match[1])
    location = match[2]
    path = paths.setdefault(name, {})
    state: Path | PathState
    if location:
        locations = path.setdefault("locations", {})
        if location in locations:
            raise ValueError(match[0])
        state = PathState(uptime=match[4])
        locations[location] = state
    else:
        if "uptime" in path:
            raise ValueError(match[0])
        path["uptime"] = match[4]
        state = path
    if present(match[3]):
        state["flags"] = match[3].split()
    return state


def _interface_list(route: Route, heading: str) -> dict[str, Path] | None:
    if heading == "Incoming Interface List":
        return route.setdefault("incoming_interfaces", {})
    if heading == "Outgoing Interface List":
        return route.setdefault("outgoing_interfaces", {})
    return None


def _route_fields(route: Route, lines: list[str]) -> dict[str, str]:
    """Scope flags and labels to the route or its current interface."""
    metadata = []
    paths = None
    current = None
    in_list = False
    for line in lines:
        if line.endswith(" Interface List"):
            in_list = True
            current = None
            paths = _interface_list(route, line)
        elif not in_list:
            if _PATH.fullmatch(line):
                raise ValueError(line)
            metadata.append(line)
        elif paths is not None:
            if match := _PATH.fullmatch(line):
                current = _add_path(paths, match)
            elif current and line.startswith("Flags:"):
                flags = line.partition(":")[2]
                if present(flags):
                    current.setdefault("flags", []).extend(flags.split())
            elif re.fullmatch(XR_INTERFACE, line.split()[0]):
                raise ValueError(line)
    return labels(metadata)


def _route(match: re.Match[str], lines: list[str]) -> Route:
    route: Route = {}
    if present(match[4]):
        route["flags"] = match[4].split()
    if match[3] and present(match[3]):
        route["rpf_neighbor"] = match[3]
    fields = _route_fields(route, lines)
    if "Flags" in fields:
        route.setdefault("flags", []).extend(fields["Flags"].split())
    if "MVPN TID" in fields:
        route["mvpn_tid"] = fields["MVPN TID"]
    if "MVPN Remote TID" in fields:
        route["mvpn_remote_tid"] = fields["MVPN Remote TID"]
    if "MVPN Payload" in fields:
        route["mvpn_payload"] = fields["MVPN Payload"].split()
    if "MDT IFH" in fields:
        route["mdt_ifh"] = fields["MDT IFH"]
    if "Up" in fields:
        route["uptime"] = fields["Up"]
    if not route:
        raise ValueError("Empty MRIB route")
    return route


@register(
    OS.CISCO_IOSXR,
    r"show mrib(?: vrf (?P<vrf_name>\S+))?(?: (?P<af>ipv4|ipv6))? route",
    doc_template="show mrib [vrf <vrf-name>] [<af>] route",
)
class ShowMribRouteParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show mrib route."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract mrib route data."""
        groups: dict[str, dict[str, Route]] = {}
        allow_empty = "IP Multicast Routing Information Base" in output
        rows = _rows(output)
        for match, lines in blocks(
            rows,
            _HEADER,
            r"\(\s*(?:[^,\s()]+\s*,|[\da-fA-F:]+[.:])",
            allow_empty=allow_empty,
        ):
            sources = groups.setdefault(match[2], {})
            if match[1] in sources:
                raise ValueError("Repeated MRIB route")
            sources[match[1]] = _route(match, lines)
        return {"groups": groups}
