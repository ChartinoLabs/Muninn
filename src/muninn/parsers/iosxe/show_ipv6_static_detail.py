"""Parse IOS-XE 'show ipv6 static detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, blocks, interface, lines, present
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_static_detail import (
        ShowIpv6StaticDetailResultWithNulls,
    )

TrackId = Annotated[str, SchemaDoc("Tracked object number.")]


class TrackedObject(TypedDict):
    """State reported for a tracked object."""

    state: NotRequired[str]


class StaticPath(TypedDict):
    """One configured route and its resolution or rejection details."""

    installed: NotRequired[bool]
    next_hop: NotRequired[str]
    outgoing_interface: NotRequired[str]
    distance: NotRequired[int]
    tag: NotRequired[int]
    resolved_paths: NotRequired[int]
    max_depth: NotRequired[int]
    resolved_interfaces: NotRequired[list[str]]
    rejected_by: NotRequired[str]
    tracked_objects: NotRequired[dict[TrackId, TrackedObject]]


class StaticTable(TypedDict):
    """Alternative static paths for each prefix."""

    routes: dict[Prefix, list[StaticPath]]


class ShowIpv6StaticDetailResult(TypedDict):
    """IPv6 static route tables by VRF."""

    vrfs: dict[VrfName, StaticTable]


_ROUTE = re.compile(
    r"(\*\s+)?([\da-fA-F:]+/\d+) via "
    rf"(?:([\da-fA-F]*:[\da-fA-F:]+), )?(?:({INTERFACE_NAME}), )?"
    rf"distance ({NUMBER})(?:, tag ({NUMBER}))?"
)


def _path(match: re.Match[str]) -> StaticPath:
    installed, _, address, name, distance, tag = match.groups()
    if not address and not name:
        raise ValueError(f"Missing static next hop: {match[0]}")
    path = StaticPath()
    if present(distance):
        path["distance"] = int(distance)
    if installed:
        path["installed"] = True
    if name:
        path["outgoing_interface"] = interface(name)
    if address:
        path["next_hop"] = address
    if tag and present(tag):
        path["tag"] = int(tag)
    return path


def _resolution(path: StaticPath, match: re.Match[str]) -> None:
    if "resolved_paths" in path or "max_depth" in path:
        raise ValueError(f"Duplicate resolution: {match[0]}")
    if present(match[1]):
        path["resolved_paths"] = int(match[1])
    if present(match[2]):
        path["max_depth"] = int(match[2])


def _detail(path: StaticPath, line: str) -> None:
    if match := re.fullmatch(
        rf"Resolves to ({NUMBER}) paths \(max depth ({NUMBER})\)", line
    ):
        _resolution(path, match)
    elif match := re.fullmatch(rf"via ({INTERFACE_NAME})", line):
        path.setdefault("resolved_interfaces", []).append(interface(match[1]))
    elif match := re.fullmatch(r"Rejected by (.+)", line):
        if "rejected_by" in path:
            raise ValueError(f"Duplicate rejection: {line}")
        if present(match[1]):
            path["rejected_by"] = match[1]
    elif match := re.fullmatch(r"Tracked object (\d+) is (.+)", line):
        tracked = TrackedObject()
        if present(match[2]):
            tracked["state"] = match[2]
        add(path.setdefault("tracked_objects", {}), match[1], tracked, line)
    else:
        raise ValueError(f"Invalid static route detail: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 static vrf (?P<vrf>[^\s|]+) detail",
    doc_template="show ipv6 static vrf <vrf> detail",
)
@register(OS.CISCO_IOSXE, "show ipv6 static detail")
class ShowIpv6StaticDetailParser(
    BaseParser[ShowIpv6StaticDetailResult, "ShowIpv6StaticDetailResultWithNulls"]
):
    """Parse 'show ipv6 static detail' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6StaticDetailResult:
        """Attach resolution and tracking information to the preceding path."""
        vrfs: dict[str, StaticTable] = {}
        heading = re.compile(r"IPv6 Static routes Table - (\S+)")
        for header, rows in blocks(lines(output), heading):
            table = StaticTable(routes={})
            add(vrfs, header[1], table, header[0])
            while rows and re.match(r"Codes:|\S+ - ", rows[0]):
                rows.pop(0)
            for match, details in blocks(rows, _ROUTE):
                path = _path(match)
                for line in details:
                    _detail(path, line)
                paths = table["routes"].setdefault(match[2], [])
                if path in paths:
                    raise ValueError(f"Duplicate static path: {match[0]}")
                paths.append(path)
        return {"vrfs": vrfs}
