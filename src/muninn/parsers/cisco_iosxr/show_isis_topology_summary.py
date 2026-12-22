"""Parse Cisco IOS-XR `show isis topology summary`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_topology_summary import (
        ShowIsisTopologySummaryResultWithNulls,
    )

InstanceId = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
LevelNumber = Annotated[str, SchemaDoc("IS-IS level number, such as `1` or `2`.")]
NodeKind = Annotated[
    str, SchemaDoc("Node type, either `Router`, `Pseudo` or `Total` for both.")
]


class NodeCounts(TypedDict):
    """Node counts for a single IS-IS level and node kind."""

    reachable: int
    unreachable: int
    total: int
    all_nodes: int


class ShowIsisTopologySummaryResult(TypedDict):
    """Counts by instance, topology, level and node kind."""

    instances: dict[
        InstanceId, dict[AddressFamily, dict[LevelNumber, dict[NodeKind, NodeCounts]]]
    ]


@register(OS.CISCO_IOSXR, "show isis topology summary")
class ShowIsisTopologySummaryParser(
    BaseParser[ShowIsisTopologySummaryResult, "ShowIsisTopologySummaryResultWithNulls"]
):
    """Read show isis topology summary on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ISIS})

    @classmethod
    def parse(cls, output: str) -> ShowIsisTopologySummaryResult:
        """Extract IS-IS topology summary data from the command output."""
        instances: dict[str, dict[str, dict[str, dict[str, NodeCounts]]]] = {}
        table: dict[str, dict[str, NodeCounts]] = {}
        levels: list[str] = []
        for line in output.splitlines():
            if header := re.match(
                r"IS-IS (\S+) IS Topology Summary (.+)", line.strip()
            ):
                table = instances.setdefault(header[1], {}).setdefault(header[2], {})
                levels = []
            elif line.strip().startswith(("L1", "L2")):
                levels = re.findall(r"L([12])", line)
            elif row := re.match(r"\s*(Router|Pseudo|Total) nodes:(.*)", line):
                counts = re.findall(r"(\d+)\s+(\d+)\s+(\d+)/(\d+)", row[2])
                for level, values in zip(levels, counts, strict=True):
                    reach, unreach, total, all_nodes = map(int, values)
                    table.setdefault(level, {})[row[1]] = {
                        "reachable": reach,
                        "unreachable": unreach,
                        "total": total,
                        "all_nodes": all_nodes,
                    }
        if not any(
            table for topologies in instances.values() for table in topologies.values()
        ):
            msg = "No topology counts"
            raise ValueError(msg)
        return {"instances": instances}
