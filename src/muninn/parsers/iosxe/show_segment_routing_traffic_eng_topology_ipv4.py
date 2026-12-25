"""Parse IOS-XE show segment-routing traffic-eng topology ipv4."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value
from ._segment_routing import check_key, sr_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_traffic_eng_topology_ipv4 import (
        ShowSegmentRoutingTrafficEngTopologyIpv4ResultWithNulls,
    )

NodeId = Annotated[str, SchemaDoc("Printed topology node number.")]
LinkId = Annotated[str, SchemaDoc("Link index within the node.")]
AdjacencySid = Annotated[str, SchemaDoc("Adjacency SID label.")]


class Router(TypedDict):
    """Router identity in the traffic engineering topology."""

    te_router_id: NotRequired[str]
    protocol: str
    router_id: NotRequired[str]
    area_id: NotRequired[str]
    domain_id: NotRequired[str]
    asn: NotRequired[str]


class PrefixSid(TypedDict):
    """Label advertised for one prefix."""

    label: NotRequired[int]
    type: NotRequired[str]
    domain_id: NotRequired[str]
    flags: NotRequired[list[str]]


class Metrics(TypedDict, total=False):
    """Link metrics."""

    igp: int
    te: int
    delay: int


class Bandwidth(TypedDict, total=False):
    """Link bandwidth in the units printed by the CLI."""

    total: int
    reservable: int


class Link(TypedDict):
    """Local and remote topology endpoints with link attributes."""

    local_address: NotRequired[str]
    remote_address: NotRequired[str]
    local_node: NotRequired[Router]
    remote_node: NotRequired[Router]
    metric: NotRequired[Metrics]
    bandwidth: NotRequired[Bandwidth]
    admin_groups: NotRequired[str]
    adjacency_sids: NotRequired[dict[AdjacencySid, str]]


class Node(Router):
    """One topology node with advertised prefix SIDs and links."""

    prefix_sids: NotRequired[dict[Prefix, PrefixSid]]
    links: NotRequired[dict[LinkId, Link]]


class ShowSegmentRoutingTrafficEngTopologyIpv4Result(TypedDict):
    """IPv4 traffic engineering topology by node number."""

    nodes: dict[NodeId, Node]


_ADDRESS = rf"({IPV4_ADDRESS}|{PLACEHOLDER})"
_LINK = rf"Link\[(\d+)\]: local address {_ADDRESS}, remote address {_ADDRESS}"
_PREFIX = (
    rf"Prefix ({IPV4_ADDRESS}), label {NUMBER} \(([^)]+)\), "
    r"domain ID (\S+), flags:\s*(.*)"
)
_ADJ = r"(\d+) \(([^)]+)\)"


def _router(lines: MplsLines) -> Router:
    te = lines.accept(rf"TE router ID: {_ADDRESS}")
    row = lines.take(
        rf"(\S+) router ID: {_ADDRESS} area ID: (\S+) "
        r"domain ID: (\S+) ASN: (\S+)"
    )
    router = Router(protocol=row[1])
    if has_value(row[2]):
        router["router_id"] = row[2]
    if has_value(row[3]):
        router["area_id"] = row[3]
    if has_value(row[4]):
        router["domain_id"] = row[4]
    if has_value(row[5]):
        router["asn"] = row[5]
    if te and has_value(te[1]):
        router["te_router_id"] = te[1]
    return router


def _prefixes(lines: MplsLines) -> dict[str, PrefixSid]:
    entries: dict[str, PrefixSid] = {}
    while row := lines.accept(_PREFIX):
        check_key(entries, row[1], row[0])
        entry = PrefixSid()
        if row[2]:
            entry["label"] = int(row[2])
        if has_value(row[3]):
            entry["type"] = row[3]
        if has_value(row[4]):
            entry["domain_id"] = row[4]
        if has_value(row[5]):
            entry["flags"] = re.split(r"\s*,\s*", row[5])
        entries[row[1]] = entry
    return entries


def _metrics(lines: MplsLines, link: Link) -> None:
    if row := lines.accept(rf"Metric: IGP {NUMBER}, TE {NUMBER}, Delay {NUMBER}"):
        metrics = Metrics()
        if row[1]:
            metrics["igp"] = int(row[1])
        if row[2]:
            metrics["te"] = int(row[2])
        if row[3]:
            metrics["delay"] = int(row[3])
        if metrics:
            link["metric"] = metrics
    if row := lines.accept(rf"Bandwidth: Total {NUMBER}, Reservable {NUMBER}"):
        bw = Bandwidth()
        if row[1]:
            bw["total"] = int(row[1])
        if row[2]:
            bw["reservable"] = int(row[2])
        if bw:
            link["bandwidth"] = bw


def _adjacencies(line: str) -> dict[str, str]:
    sids: dict[str, str] = {}
    for label, protection in re.findall(_ADJ, line):
        check_key(sids, label, line)
        sids[label] = protection
    return sids


def _links(lines: MplsLines) -> dict[str, Link]:
    links: dict[str, Link] = {}
    while row := lines.accept(_LINK):
        check_key(links, row[1], row[0])
        link = Link()
        if has_value(row[2]):
            link["local_address"] = row[2]
        if has_value(row[3]):
            link["remote_address"] = row[3]
        if lines.accept("Local node:"):
            link["local_node"] = _router(lines)
        if lines.accept("Remote node:"):
            link["remote_node"] = _router(lines)
        _metrics(lines, link)
        if (groups := lines.accept(r"Admin-groups: (\S+)")) and has_value(groups[1]):
            link["admin_groups"] = groups[1]
        if adj := lines.accept(rf"Adj SID: {_ADJ}(?:\s+{_ADJ})*"):
            link["adjacency_sids"] = _adjacencies(adj[0])
        links[row[1]] = link
    return links


@register(OS.CISCO_IOSXE, "show segment-routing traffic-eng topology ipv4")
class ShowSegmentRoutingTrafficEngTopologyIpv4Parser(
    BaseParser[
        ShowSegmentRoutingTrafficEngTopologyIpv4Result,
        "ShowSegmentRoutingTrafficEngTopologyIpv4ResultWithNulls",
    ]
):
    """Parse show segment-routing traffic-eng topology ipv4 on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingTrafficEngTopologyIpv4Result:
        """Read the IPv4 nodes, advertised labels, and links."""
        lines = sr_lines(output)
        nodes: dict[str, Node] = {}
        while lines.line:
            row = lines.take(r"Node (\d+):")
            check_key(nodes, row[1], row[0])
            node = Node(**_router(lines))
            if lines.accept("Prefix SID:"):
                node["prefix_sids"] = _prefixes(lines)
            if links := _links(lines):
                node["links"] = links
            nodes[row[1]] = node
        if not nodes:
            raise ValueError("Missing topology nodes")
        return {"nodes": nodes}
