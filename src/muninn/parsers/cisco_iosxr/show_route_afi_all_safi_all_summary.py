"""IOS-XR route summaries across address families."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_route_ipv4_filtered import (
    RouteCounts,
    RouteSource,
    parse_route_counts,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_route_afi_all_safi_all_summary import (
        RouteSummaryResultWithNulls,
    )

VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
Family = Annotated[str, SchemaDoc("Address family, either `IPv4` or `IPv6`.")]
Subfamily = Annotated[
    str, SchemaDoc("Subsequent address family, such as `Unicast` or `Multicast`.")
]


class RouteSummaryResult(TypedDict):
    """Tables by VRF, address family, subsequent family and source."""

    vrfs: dict[VrfKey, dict[Family, dict[Subfamily, dict[RouteSource, RouteCounts]]]]


def _parse_tables(output: str, vrf: str | None) -> RouteSummaryResult:
    """Merge repeated VRF sections across address families."""
    result = RouteSummaryResult(vrfs={})
    output = "\n".join(map(str.strip, output.splitlines()))
    for block in re.split(
        r"(?m)(?=^(?:VRF: |IPv[46] (?:Unicast|Multicast):$))", output
    ):
        title, _, body = block.partition("\n")
        if title.startswith("VRF: "):
            if "Route Source" in body:
                raise ValueError(f"Unexpected data after {title}")
            vrf = title[5:].strip()
        elif family := re.fullmatch(r"(IPv[46]) (Unicast|Multicast):", title.strip()):
            if not vrf:
                raise ValueError("Missing VRF for route table")
            tables = result["vrfs"].setdefault(vrf, {}).setdefault(family[1], {})
            if family[2] in tables:
                raise ValueError(f"Duplicate route table: {title}")
            tables[family[2]] = parse_route_counts(body, multi_table=True)
        elif "Route Source" in block:
            raise ValueError(f"Unrecognized route table: {title}")
    if not result["vrfs"]:
        raise ValueError("No address family tables")
    return result


@register(OS.CISCO_IOSXR, "show route afi-all safi-all summary")
class ShowRouteAllSummaryParser(
    BaseParser[RouteSummaryResult, "RouteSummaryResultWithNulls"]
):
    """Parse address family tables in the default VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> RouteSummaryResult:
        """Read tables without a VRF filter."""
        return _parse_tables(output, "default")


@register(OS.CISCO_IOSXR, r"show route vrf (?P<vrf>\S+) afi-all safi-all summary")
class ShowRouteVrfAllSummaryParser(
    BaseParser[RouteSummaryResult, "RouteSummaryResultWithNulls"]
):
    """Read VRF names from the command echo or section titles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> RouteSummaryResult:
        """Require a printed VRF name for scoped queries."""
        command = re.search(
            r"show\s+route\s+vrf\s+(\S+)\s+afi-all", output, re.IGNORECASE
        )
        vrf = command[1] if command and command[1].lower() != "all" else None
        return _parse_tables(output, vrf)
