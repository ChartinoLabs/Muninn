"""Parse IOS-XE FED PBR route map sequences."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

from ._fed_access import fed_lines, table_rows, values
from ._fed_acl import ClassGroupId
from ._fields import CELL, add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_pbr_info_route_map import (
        ShowFedPbrInfoRouteMapResultWithNulls,
    )


RouteMapName = Annotated[str, SchemaDoc("Route map name.")]


class Sequence(TypedDict):
    """Next hop selection for one sequence."""

    class_id: str
    adj_id: NotRequired[str]
    vrf_id: NotRequired[str]
    table_id: NotRequired[str]
    ip_addr: NotRequired[str]
    ipv6_addr: NotRequired[str]


class Group(TypedDict):
    """Protocol, attachment, and route map sequences."""

    protocol: NotRequired[str]
    is_cgm_attach: NotRequired[bool]
    ref_cnt: NotRequired[int]
    sequences: NotRequired[dict[SequenceNumber, Sequence]]


class ShowFedPbrInfoRouteMapResult(TypedDict):
    """Class groups by route map and CG ID."""

    route_maps: dict[RouteMapName, dict[ClassGroupId, Group]]


def _sequences(lines: Lines) -> dict[str, Sequence]:
    sequences: dict[str, Sequence] = {}
    while seq := lines.take(r"Class ID:\s*(\d+)\s+Seq Num:\s*(\d+)"):
        data = Sequence(class_id=seq[1])
        if row := lines.take(
            rf"Adj_id:\s*(?P<adj_id>{CELL})\s+Vrf_id:\s*(?P<vrf_id>{CELL})"
            rf"\s+Table_id:\s*(?P<table_id>{CELL})\s+"
            r"(?:IP_addr:\s*(?P<ip_addr>\S*)|IPv6_addr:\s*(?P<ipv6_addr>\S*))"
        ):
            data.update(cast(Sequence, values(row)))
        add(sequences, seq[2], data, seq[0])
    return sequences


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) pbr info route-map "
    r"(?P<route_map>[^\s|]+)",
    doc_template="show platform software fed switch <switch> pbr info route-map "
    "<route-map>",
)
class ShowFedPbrInfoRouteMapParser(
    BaseParser[ShowFedPbrInfoRouteMapResult, "ShowFedPbrInfoRouteMapResultWithNulls"]
):
    """Parse FED PBR route map sequences."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedPbrInfoRouteMapResult:
        """Read PBR route map sequences."""
        lines = fed_lines(output)
        lines.expect("List of Route-Map Entries:")
        result = ShowFedPbrInfoRouteMapResult(route_maps={})
        for name in table_rows(lines, r"Route-map Name:\s*(\S+)"):
            row = lines.expect(
                rf"CG_ID:\s*(\d+)\s+Protocol:\s*(?P<protocol>{CELL})"
                rf"\s+Is_CGM_Attach:\s*(?P<is_cgm_attach>{CELL})"
            )
            group = cast(Group, values(row, yes_no_fields=("is_cgm_attach",)))
            if (count := lines.number(r"Ref Cnt:\s*(.+)")) is not None:
                group["ref_cnt"] = count
            if lines.take("Route-Map Sequence List"):
                group["sequences"] = _sequences(lines)
            add(result["route_maps"].setdefault(name[1], {}), row[1], group, row[0])
        lines.finish()
        return result
