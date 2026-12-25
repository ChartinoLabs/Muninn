"""Parse IOS-XR show ospfv3 topology prefixes."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AreaId, OspfProcessId
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._mpls import IPV6_ADDRESS
from ._ospfv3_topology import (
    InstanceName,
    InterfaceId,
    NodeHeader,
    RouterId,
    instances,
    read_nodes,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_topology_prefixes import ResultWithNulls


class Node(NodeHeader):
    """IPv6 prefixes advertised by a topology node."""

    prefix_count: NotRequired[int]
    prefixes: list[str]


class Area(TypedDict):
    """Router nodes and network pseudonodes in an area."""

    node_count: int
    nodes: dict[RouterId, Node]
    pseudonodes: NotRequired[dict[RouterId, dict[InterfaceId, Node]]]


class Instance(TypedDict):
    """OSPFv3 topology seen by the local router."""

    router_id: str
    areas: dict[AreaId, Area]


class Result(TypedDict):
    """Topology by OSPFv3 process and instance."""

    processes: dict[OspfProcessId, dict[InstanceName, Instance]]


def _node(lines: Lines, header: NodeHeader, count: str | None) -> Node:
    if count is None:
        raise ValueError("Missing node prefix count")
    prefixes: list[str] = []
    while m := lines.take(rf"Prefix\s*:\s*({IPV6_ADDRESS}/\d+)"):
        if m[1] in prefixes:
            raise ValueError(m[0])
        prefixes.append(m[1])
    return Node(**header, prefixes=prefixes, **numbers(prefix_count=count))


@register(OS.CISCO_IOSXR, "show ospfv3 topology prefixes")
class ShowOspfv3TopologyPrefixesParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show ospfv3 topology prefixes output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(processes={})
        for process, name, router_id in instances(lines):
            table = result["processes"].setdefault(process, {})
            check_new(table, name, process)
            instance = table[name] = Instance(router_id=router_id, areas={})
            while m := lines.take(r"Area\s*:\s*(\S+) \((\d+) nodes\)"):
                check_new(instance["areas"], m[1], m[0])
                routers, pseudo = read_nodes(
                    lines, rf"\s+\({NUMBER} prefix\(es\)\)", _node
                )
                area = Area(node_count=int(m[2]), nodes=routers)
                if pseudo:
                    area["pseudonodes"] = pseudo
                instance["areas"][m[1]] = area
            if not instance["areas"]:
                raise ValueError(lines.line or "Missing OSPFv3 areas")
        if not result["processes"]:
            raise ValueError("Missing OSPFv3 process")
        return result
