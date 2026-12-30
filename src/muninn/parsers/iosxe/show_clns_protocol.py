"""Parse 'show clns protocol' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    check_key,
    fields,
    interface,
    lines,
    read_fields,
    reported,
    sections,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_clns_protocol import ShowClnsProtocolResultWithNulls


class ClnsRouter(TypedDict, total=False):
    """IS-IS router parameters and supported interfaces."""

    process_id: str
    system_id: str
    is_type: str
    lsp_mtu: int
    manual_area_addresses: list[str]
    routing_area_addresses: list[str]
    interfaces: dict[InterfaceName, list[str]]
    redistribute: list[str]
    distance_l2_clns: int
    rrr_level: str
    generate_narrow_metrics: str
    accept_narrow_metrics: str
    generate_wide_metrics: str
    accept_wide_metrics: str
    parallel_flooding: str
    lsp_fast_flooding: str
    adjacency_stagger: str


class ShowClnsProtocolResult(TypedDict):
    """IS-IS processes by router tag."""

    tags: dict[IsisInstance, ClnsRouter]


_ROUTER = re.compile(r"IS-IS Router: (<Null Tag>|\S+)(?: \((\S+)\))?")
_PROPERTIES = (
    (
        r"System Id:\s+(\S+)\s+IS-Type:\s+(\S+)(?:\s+lsp-mtu:\s+(\d+))?",
        "system_id is_type lsp_mtu",
    ),
    (r"Distance for L2 CLNS routes:\s+(\d+)", "distance_l2_clns"),
    (r"RRR level:\s+(.+)", "rrr_level"),
    (r"Generate narrow metrics:\s+(.+)", "generate_narrow_metrics"),
    (r"Accept narrow metrics:\s+(.+)", "accept_narrow_metrics"),
    (r"Generate wide metrics:\s+(.+)", "generate_wide_metrics"),
    (r"Accept wide metrics:\s+(.+)", "accept_wide_metrics"),
    (r"Parallel flooding:\s+(.+)", "parallel_flooding"),
    (r"LSP fast flooding:\s+(.+)", "lsp_fast_flooding"),
    (r"Adjacency stagger:\s+(.+)", "adjacency_stagger"),
)
_LISTS = {
    "Manual area address(es):": "manual_area_addresses",
    "Routing for area address(es):": "routing_area_addresses",
    "Redistribute:": "redistribute",
    "Redistribute(CLNS):": "redistribute",
}


def _router(header: re.Match[str], rows: list[str]) -> ClnsRouter:
    router = ClnsRouter()
    fields(router, header[0], process_id=header[2])
    items: list[str] | None = None
    item_pattern = ""
    interfaces: dict[str, list[str]] | None = None
    for row in rows:
        if row in _LISTS:
            items = []
            item_pattern = (
                r"\S+ \(on by default\)"
                if _LISTS[row] == "redistribute"
                else r"(?:[\da-fA-F]{2})+(?:\.(?:[\da-fA-F]{2})+)*"
            )
            interfaces = None
            fields(router, row, **{_LISTS[row]: items})
        elif row in {"Interfaces supported by IS-IS:", "No interfaces in domain/area."}:
            items = None
            interfaces = {}
            fields(router, row, interfaces=interfaces)
        elif read_fields(router, row, _PROPERTIES, strings=("system_id",)):
            items = interfaces = None
        elif interfaces is not None and re.fullmatch(
            rf"{INTERFACE_NAME}(?: - .+)?", row
        ):
            raw, *families = row.split(" - ")
            name = interface(raw)
            check_key(interfaces, name, row)
            interfaces[name] = [family for family in families if reported(family)]
        elif items is not None and re.fullmatch(item_pattern, row):
            items.append(row)
        else:
            raise ValueError(f"Invalid CLNS router detail: {row}")
    return router


@register(OS.CISCO_IOSXE, "show clns protocol")
class ShowClnsProtocolParser(
    BaseParser[ShowClnsProtocolResult, "ShowClnsProtocolResultWithNulls"]
):
    """Parser for 'show clns protocol'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowClnsProtocolResult:
        """Parse show clns protocol output."""
        tags: dict[str, ClnsRouter] = {}
        for header, rows in sections(lines(output), _ROUTER):
            check_key(tags, header[1], header[0])
            tags[header[1]] = _router(header, rows)
        return {"tags": tags}
