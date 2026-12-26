"""Parse IOS-XE show segment-routing mpls mapping-server."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._segment_routing import (
    Advertisements,
    Algorithm,
    PrefixSid,
    advertised_sids,
    check_key,
    prefix_sids,
    sr_lines,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_mapping_server import (
        ShowSegmentRoutingMplsMappingServerResultWithNulls,
    )


class ExportMaps(TypedDict):
    """Local and remote exports for one algorithm."""

    export: NotRequired[dict[Prefix, PrefixSid]]
    remote_export: NotRequired[dict[Prefix, Advertisements]]


class ShowSegmentRoutingMplsMappingServerResult(TypedDict):
    """Mapping server prefix SID exports by algorithm."""

    algorithms: dict[Algorithm, ExportMaps]


@register(OS.CISCO_IOSXE, "show segment-routing mpls mapping-server ipv4")
class ShowSegmentRoutingMplsMappingServerParser(
    BaseParser[
        ShowSegmentRoutingMplsMappingServerResult,
        "ShowSegmentRoutingMplsMappingServerResultWithNulls",
    ]
):
    """Parse mapping server exports on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsMappingServerResult:
        """Preserve empty export tables and each remote advertisement source."""
        lines = sr_lines(output)
        algorithms: dict[str, ExportMaps] = {}
        while lines.line:
            row = lines.take(r"PREFIX_SID_(REMOTE_)?EXPORT_MAP\s+(ALGO_\d+)")
            maps = algorithms.setdefault(row[2], ExportMaps())
            if row[1]:
                check_key(maps, "remote_export", row[0])
                maps["remote_export"] = advertised_sids(lines, export=True)
            else:
                check_key(maps, "export", row[0])
                maps["export"] = prefix_sids(lines, export=True)
        if not algorithms:
            raise ValueError("Missing prefix SID export maps")
        return {"algorithms": algorithms}
