"""Parse IOS-XE 'show l2fib path-list' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add
from muninn.parsers.iosxe._l2fib import (
    ForwardingPath,
    PathListId,
    entries,
    fib_lines,
    fields,
    path,
)
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_path_list import ShowL2fibPathListResultWithNulls


class PathList(TypedDict):
    """Ethernet segment and paths of one path list."""

    path_list_type: NotRequired[str]
    ethernet_segment: NotRequired[str]
    path_count: NotRequired[int]
    paths: NotRequired[dict[NeighborAddress, ForwardingPath]]


class ShowL2fibPathListResult(TypedDict):
    """Path lists by ID."""

    path_lists: dict[PathListId, PathList]


_FIELDS: Fields = {
    "PathList Type": ("path_list_type", str),
    "Ethernet Segment": ("ethernet_segment", str),
    "Path Count": ("path_count", int),
}


@register(
    OS.CISCO_IOSXE,
    r"show l2fib path-list (?P<path_list_id>\d+)",
    doc_template="show l2fib path-list <path-list-id>",
)
@register(OS.CISCO_IOSXE, "show l2fib path-list detail")
class ShowL2fibPathListParser(
    BaseParser[ShowL2fibPathListResult, "ShowL2fibPathListResultWithNulls"]
):
    """Parse L2FIB path lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowL2fibPathListResult:
        """Read L2FIB path lists."""
        result = ShowL2fibPathListResult(path_lists={})
        for key, body in entries(fib_lines(output), "PathList ID"):
            values, path_rows = fields(body, _FIELDS, "Paths")
            paths: dict[str, ForwardingPath] = {}
            for row in path_rows:
                item = path(row)
                add(paths, item["endpoint"], item, row)
            entry = cast(PathList, values)
            if paths:
                entry["paths"] = paths
            add(result["path_lists"], key, entry, f"PathList ID: {key}")
        return result
