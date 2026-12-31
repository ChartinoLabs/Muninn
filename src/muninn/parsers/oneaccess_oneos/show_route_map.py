"""Parse OneAccess OneOS 'show route-map' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import blocks, fields, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_route_map import ShowRouteMapResultWithNulls

MapName = Annotated[str, SchemaDoc("Route map name.")]


class Entry(TypedDict):
    """Route map match and set clauses."""

    action: str
    match_as_path: NotRequired[str]
    match_ip_prefix_list: NotRequired[str]
    set_origin: NotRequired[str]
    set_metric: NotRequired[int]
    set_local_preference: NotRequired[int]
    set_as_path_prepend: NotRequired[list[str]]


class ShowRouteMapResult(TypedDict):
    """Route map actions and clauses by sequence."""

    route_maps: dict[MapName, dict[SequenceNumber, Entry]]


_CLAUSES = {
    r"match as-path\s+(\S+)": ("match_as_path",),
    r"match ip address prefix-list\s+(\S+)": ("match_ip_prefix_list",),
    r"set origin\s+(\S+)": ("set_origin",),
    r"set metric\s+(\S+)": ("set_metric",),
    r"set local-preference\s+(\S+)": ("set_local_preference",),
    r"set as-path prepend\s+(.+)": ("set_as_path_prepend",),
}


@register(OS.ONEACCESS_ONEOS, "show route-map")
class ShowRouteMapParser(BaseParser[ShowRouteMapResult, "ShowRouteMapResultWithNulls"]):
    """Parse 'show route-map'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouteMapResult:
        """Read route map actions and clauses by sequence."""
        result = ShowRouteMapResult(route_maps={})
        for head, rows in blocks(
            lines(output, cls.command), r"route-map (\S+) (\S+) (\d+)"
        ):
            if not rows or rows[-1] != "exit":
                raise ValueError(f"Missing exit for {head[0]}: {rows[-1:]}")
            rows.pop()
            entry = fields(
                rows,
                _CLAUSES,
                {
                    "set_metric": int,
                    "set_local_preference": int,
                    "set_as_path_prepend": str.split,
                },
            )
            entry["action"] = head[2]
            insert(
                result["route_maps"].setdefault(head[1], {}),
                head[3],
                cast(Entry, entry),
                head[0],
            )
        return result
