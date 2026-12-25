"""Parse IOS-XE BGP cluster IDs and client-to-client reflection settings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import NUMBER, bgp_lines, present
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_all_cluster_ids import (
        ShowBgpAllClusterIdsResultWithNulls,
    )

ClusterId = Annotated[str, SchemaDoc("BGP cluster ID in dotted decimal.")]


class Reflection(TypedDict):
    """Client-to-client reflection settings."""

    configured: NotRequired[str]
    used: NotRequired[str]


class Cluster(Reflection):
    """Neighbor count and reflection settings for one cluster."""

    neighbors: NotRequired[int]


class ShowBgpAllClusterIdsResult(TypedDict):
    """Global reflection settings and the cluster table."""

    global_cluster_id: str
    configured_cluster_id: NotRequired[str]
    all: NotRequired[Reflection]
    intra_cluster: NotRequired[Reflection]
    clusters: NotRequired[dict[ClusterId, Cluster]]


_GLOBAL = re.compile(r"Global cluster-id:\s+(\S+) \(configured: (\S+)\)")
_REFLECTION = re.compile(
    r"(all \(inter-cluster and intra-cluster\)|intra-cluster):\s+(\S+)(?:\s+(\S+))?"
)
_ROW = re.compile(rf"({IPV4_ADDRESS})\s+({NUMBER})\s+(\S+)(?:\s+(\S+))?")


def _reflection(first: str, second: str | None, used_column: bool) -> Reflection:
    # A single state can be aligned under either of the two headings.
    result: Reflection = {}
    if present(first):
        if used_column and not second:
            result["used"] = first
        else:
            result["configured"] = first
    if second and present(second):
        result["used"] = second
    return result


def _parse_line(line: str, result: ShowBgpAllClusterIdsResult) -> None:
    if line == "List of cluster-ids:" or " ".join(line.split()) == (
        "BGP client-to-client reflection: Configured Used"
    ):
        return
    if match := _REFLECTION.fullmatch(line):
        reflection = _reflection(match[2], match[3], match.start(2) >= 52)
        key = "intra_cluster" if match[1] == "intra-cluster" else "all"
        if key not in result:
            result[key] = reflection
            return
    if line.split() == ["Cluster-id", "#-neighbors", "C2C-rfl-CFG", "C2C-rfl-USE"]:
        result.setdefault("clusters", {})
        return
    if "clusters" in result and (row := _ROW.fullmatch(line)):
        if row[1] not in result["clusters"]:
            cluster = Cluster(**_reflection(row[3], row[4], row.start(3) >= 40))
            if row[2].isdigit():
                cluster["neighbors"] = int(row[2])
            result["clusters"][row[1]] = cluster
            return
    raise ValueError(f"Invalid or duplicate cluster row: {line}")


@register(OS.CISCO_IOSXE, "show bgp all cluster-ids")
class ShowBgpAllClusterIdsParser(
    BaseParser[ShowBgpAllClusterIdsResult, "ShowBgpAllClusterIdsResultWithNulls"]
):
    """Parse cluster IDs on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllClusterIdsResult:
        """Read the global settings followed by the per-cluster table."""
        result = None
        for line in map(str.strip, bgp_lines(output)):
            if result is None:
                if match := _GLOBAL.fullmatch(line):
                    result = ShowBgpAllClusterIdsResult(global_cluster_id=match[1])
                    if present(match[2]):
                        result["configured_cluster_id"] = match[2]
            elif line:
                _parse_line(line, result)
        if result is None:
            raise ValueError("Missing global cluster ID")
        return result
