"""Parse IOS-XR show ospfv3 topology detail."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, NeighborRouterId, OspfProcessId
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines
from ._ospfv3_topology import (
    InstanceName,
    InterfaceId,
    NodeHeader,
    RouterId,
    instances,
    read_nodes,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_topology_detail import ResultWithNulls


class RemoteLink(TypedDict):
    """Remote direction of an OSPFv3 link."""

    neighbor: str
    local_id: int
    remote_id: int
    link_type: str


class Link(TypedDict):
    """Link attributes and the reverse direction."""

    remote_id: int
    link_type: str
    metric: NotRequired[int]
    remote_link: NotRequired[RemoteLink]
    oper_flags: str
    contributing_lsas: str


class Node(NodeHeader):
    """Topology node with links by neighbor and local interface ID."""

    oper_flags: str
    contributing_lsas: str
    link_count: NotRequired[int]
    links: NotRequired[dict[NeighborRouterId, dict[InterfaceId, Link]]]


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


_ENDPOINT = rf"Nbr ({IPV4_ADDRESS}) Local-id (\d+) Remote-id (\d+) (\S+)"
_FLAGS = r"Oper Flags\s*:\s*(\S+)"
_LSAS = r"Contributing LSAs\s*:\s*(.+)"


def _node(lines: Lines, header: NodeHeader, count: str | None) -> Node:
    node = Node(
        **header,
        oper_flags=lines.require(_FLAGS)[1],
        contributing_lsas=lines.require(_LSAS)[1],
    )
    if count and count.isdecimal():
        node["link_count"] = int(count)
        node["links"] = {}
    while m := lines.take(r"Link:\s+" + _ENDPOINT):
        links = node.setdefault("links", {}).setdefault(m[1], {})
        check_new(links, m[2], m[0])
        metric = lines.take(rf"Metric\s*:\s*{NUMBER}")
        remote = lines.take(r"Remote link\s*:\s*" + _ENDPOINT)
        link = links[m[2]] = Link(
            remote_id=int(m[3]),
            link_type=m[4],
            oper_flags=lines.require(_FLAGS)[1],
            contributing_lsas=lines.require(_LSAS)[1],
        )
        if metric and metric[1].isdecimal():
            link["metric"] = int(metric[1])
        if remote:
            link["remote_link"] = RemoteLink(
                neighbor=remote[1],
                local_id=int(remote[2]),
                remote_id=int(remote[3]),
                link_type=remote[4],
            )
    return node


@register(OS.CISCO_IOSXR, "show ospfv3 topology detail")
class ShowOspfv3TopologyDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show ospfv3 topology detail output."""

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
                    lines, rf"(?:\s+\({NUMBER} link\(s\)\))?", _node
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
