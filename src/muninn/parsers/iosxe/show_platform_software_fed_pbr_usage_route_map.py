"""Parse IOS-XE FED PBR route map usage."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER
from ._evpn import cells
from ._fed_access import fed_lines, heading
from ._fed_ifm import entry
from ._fields import CELL, add, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_pbr_usage_route_map import (
        ShowFedPbrUsageRouteMapResultWithNulls,
    )

Protocol = Annotated[str, SchemaDoc("Route map protocol.")]


class Usage(TypedDict):
    """Class group and status of a route map attachment."""

    status: NotRequired[str]
    cg_id: NotRequired[str]
    route_map_name: NotRequired[str]


class ShowFedPbrUsageRouteMapResult(TypedDict):
    """PBR usage by interface and protocol."""

    interfaces: dict[InterfaceName, dict[Protocol, Usage]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) pbr usage route-map "
    r"(?P<route_map>[^\s|]+)",
    doc_template="show platform software fed switch <switch> pbr usage route-map "
    "<route-map>",
)
class ShowFedPbrUsageRouteMapParser(
    BaseParser[ShowFedPbrUsageRouteMapResult, "ShowFedPbrUsageRouteMapResultWithNulls"]
):
    """Parse FED PBR route map usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedPbrUsageRouteMapResult:
        """Read PBR route map usage."""
        lines = fed_lines(output)
        lines.expect("-+")
        starts = heading(lines, "If-Name Protocol Status CG-ID Routemap-Name")
        result = ShowFedPbrUsageRouteMapResult(interfaces={})
        pattern = (
            rf"({INTERFACE_NAME})(?:\s+|(?=[a-zA-Z]))(\S+)\s+"
            rf"(\S+(?:\s+\S+)*?)\s+({NUMBER})\s+({CELL})"
        )
        while line := lines.client(rf"{INTERFACE_NAME}(?:\s+|(?=[a-zA-Z])).+"):
            row = re.fullmatch(pattern, line[0])
            if not row:
                padded = " ".join(cell or "-" for cell in cells(line[0], starts))
                row = re.fullmatch(pattern, padded)
            if not row or is_placeholder(row[2]):
                raise ValueError(f"Invalid PBR usage: {line[0]}")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            usage = entry(
                Usage, "status cg_id route_map_name", list(row.groups()[2:]), row[0]
            )
            add(result["interfaces"].setdefault(name, {}), row[2], usage, line[0])
        lines.finish()
        if not result["interfaces"]:
            raise ValueError("Missing PBR usage rows")
        return result
