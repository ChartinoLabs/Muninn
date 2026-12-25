"""Parse IOS-XR show pce ipv4 topology summary."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli_lines import placeholder
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pce_ipv4_topology_summary import ResultWithNulls


class PrefixSids(TypedDict):
    """Prefix SID counts."""

    total: NotRequired[int]
    regular: NotRequired[int]
    strict: NotRequired[int]


class Links(TypedDict):
    """Topology link counts."""

    total: NotRequired[int]
    epe: NotRequired[int]


class AdjacencySids(Links):
    """Adjacency SID counts."""

    unprotected: NotRequired[int]
    protected: NotRequired[int]


class UpdateStats(TypedDict, total=False):
    """IGP and BGP topology updates."""

    nodes_added: int
    nodes_deleted: int
    links_added: int
    links_deleted: int
    prefix_added: int
    prefix_deleted: int


class PrivateInformation(TypedDict, total=False):
    """Topology lookup and consistency data."""

    lookup_nodes: int
    consistent: str
    update_stats: UpdateStats


class Result(TypedDict):
    """PCE topology database summary."""

    topology_nodes: NotRequired[int]
    prefixes: NotRequired[int]
    prefix_sids: PrefixSids
    links: Links
    adjacency_sids: AdjacencySids
    private_information: NotRequired[PrivateInformation]


def _count(lines: Lines, label: str) -> str:
    return lines.require(label + rf":\s+{NUMBER}")[1]


def _optional(lines: Lines, label: str) -> str | None:
    row = lines.take(label + rf":\s+{NUMBER}")
    return row[1] if row else None


def _total(lines: Lines, label: str) -> str:
    return _count(lines, "Total" if lines.take(label + ":") else label)


def _private(lines: Lines) -> PrivateInformation:
    lookup = lines.require(rf"Lookup Nodes\s+{NUMBER}")
    info = PrivateInformation(**numbers(lookup_nodes=lookup[1]))
    if (consistent := lines.take(r"Consistent\s+(.+)")) and not placeholder(
        consistent[1]
    ):
        info["consistent"] = consistent[1]
    if lines.take(r"Update Stats \(from IGP and/or BGP\):"):
        info["update_stats"] = UpdateStats(
            **numbers(
                nodes_added=_optional(lines, "Noded added"),
                nodes_deleted=_optional(lines, "Noded deleted"),
                links_added=_optional(lines, "Links added"),
                links_deleted=_optional(lines, "Links deleted"),
                prefix_added=_optional(lines, "Prefix added"),
                prefix_deleted=_optional(lines, "Prefix deleted"),
            )
        )
    return info


@register(OS.CISCO_IOSXR, "show pce ipv4 topology summary")
class ShowPceIpv4TopologySummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show pce ipv4 topology summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("PCE's topology database summary:")
        lines.require("-+")
        nodes = _count(lines, "Topology nodes")
        prefixes = _count(lines, "Prefixes")
        sids = PrefixSids(
            **numbers(
                total=_total(lines, "Prefix SIDs"),
                regular=_optional(lines, "Regular"),
                strict=_optional(lines, "Strict"),
            )
        )
        links = Links(
            **numbers(total=_total(lines, "Links"), epe=_optional(lines, "EPE"))
        )
        adjacency = AdjacencySids(
            **numbers(
                total=_total(lines, "Adjacency SIDs"),
                unprotected=_optional(lines, "Unprotected"),
                protected=_optional(lines, "Protected"),
                epe=_optional(lines, "EPE"),
            )
        )
        result = Result(
            **numbers(topology_nodes=nodes, prefixes=prefixes),
            prefix_sids=sids,
            links=links,
            adjacency_sids=adjacency,
        )
        if lines.take("Private Information:"):
            result["private_information"] = _private(lines)
        if lines.line:
            raise ValueError(lines.line)
        return result
