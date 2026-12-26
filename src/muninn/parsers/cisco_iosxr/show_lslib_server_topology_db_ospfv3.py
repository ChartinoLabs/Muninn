"""IOS-XR OSPFv3 LSLIB node, link, and IPv6 prefix records."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields, placeholder
from ._igp_lines import NUMBER, Lines
from .show_lslib_server_producer import InstanceId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lslib_server_topology_db_ospfv3 import (
        ResultWithNulls,
    )

Nlri = Annotated[str, SchemaDoc("Encoded NLRI including its prefix length.")]


class Node(TypedDict, total=False):
    """OSPFv3 node descriptor."""

    as_number: str
    bgp_identifier: str
    area_id: str
    router_id_ipv4: str


class PrefixDescriptor(TypedDict):
    """OSPF route type and advertised IPv6 prefix."""

    ospf_route_type: str
    prefix: str


class Attributes(TypedDict, total=False):
    """Optional node flags or link and prefix metrics."""

    node_flag_bits: str
    metric: int


class Record(TypedDict):
    """Descriptors and attributes attached to a topology NLRI."""

    nlri_length_bytes: NotRequired[int]
    attribute_length_bytes: NotRequired[int]
    producers: dict[InstanceId, list[str]]
    nlri_type: str
    protocol: str
    identifier: str
    local_node: Node
    remote_node: NotRequired[Node]
    link_id: NotRequired[str]
    prefix_descriptor: NotRequired[PrefixDescriptor]
    attributes: NotRequired[Attributes]


class Result(TypedDict):
    """Topology records and the optional retrieved count."""

    entries: dict[Nlri, Record]
    retrieved_entries: NotRequired[int]


_COMMAND = (
    r"show lslib server topology-db protocol ospfv3 "
    r"instance-id (?P<instance>[^\s|]+) nlri-type"
)


def _node(lines: Lines) -> Node:
    node: Node = {}
    while fields(
        node,
        lines.line,
        (
            r"AS Number: (?P<as_number>\S+)",
            r"BGP Identifier: (?P<bgp_identifier>\S+)",
            r"Area ID: (?P<area_id>\S+)",
            r"Router ID IPv4: (?P<router_id_ipv4>\S+)",
        ),
    ):
        lines.require(".+")
    if not node:
        raise ValueError(lines.line or "Missing node descriptor")
    return node


def _producers(lines: Lines) -> dict[str, list[str]]:
    lines.require("Producers:")
    producers: dict[str, list[str]] = {}
    while m := lines.take(r"(\S+), (\S+)"):
        names = producers.setdefault(m[1], [])
        if m[2] in names:
            raise ValueError(m[0])
        names.append(m[2])
    if not producers:
        raise ValueError(lines.line or "Missing NLRI producer")
    return producers


def _record(lines: Lines) -> Record:
    length = lines.require(rf"NLRI Length: {NUMBER} bytes")
    attr = lines.require(rf"Attribute Length: {NUMBER} bytes")
    producers = _producers(lines)
    kind = lines.require("NLRI Type: (.+)")[1]
    protocol = lines.require("Protocol: (.+)")[1]
    identifier = lines.require(r"Identifier: (\S+)")[1]
    lines.require("Local Node Descriptor:")
    entry = Record(
        producers=producers,
        nlri_type=kind,
        protocol=protocol,
        identifier=identifier,
        local_node=_node(lines),
    )
    if length[1].isdigit():
        entry["nlri_length_bytes"] = int(length[1])
    if attr[1].isdigit():
        entry["attribute_length_bytes"] = int(attr[1])
    if lines.take("Remote Node Descriptor:"):
        entry["remote_node"] = _node(lines)
    if lines.take("Link Descriptor:"):
        entry["link_id"] = lines.require(r"Link ID: (\S+)")[1]
    if lines.take("Prefix Descriptor:"):
        entry["prefix_descriptor"] = PrefixDescriptor(
            ospf_route_type=lines.require(r"OSPF Route Type: (\S+)")[1],
            prefix=lines.require(r"Prefix: (\S+)")[1],
        )
    if m := lines.take("Attributes: (.+)"):
        attrs: Attributes = {}
        if not placeholder(m[1]) and not fields(
            attrs,
            m[1],
            (
                r"Node flag bits: (?P<node_flag_bits>.+)",
                r"[Mm]etric: (?P<n_metric>\S+)",
            ),
        ):
            raise ValueError(m[0])
        if attrs:
            entry["attributes"] = attrs
    return entry


@register(
    OS.CISCO_IOSXR,
    _COMMAND + " node detail",
    doc_template=(
        "show lslib server topology-db protocol ospfv3 "
        "instance-id <instance> nlri-type node detail"
    ),
)
@register(
    OS.CISCO_IOSXR,
    _COMMAND + " link detail",
    doc_template=(
        "show lslib server topology-db protocol ospfv3 "
        "instance-id <instance> nlri-type link detail"
    ),
)
@register(
    OS.CISCO_IOSXR,
    _COMMAND + " ipv6-prefix detail",
    doc_template=(
        "show lslib server topology-db protocol ospfv3 "
        "instance-id <instance> nlri-type ipv6-prefix detail"
    ),
)
class ShowLslibServerTopologyDbOspfv3Parser(BaseParser[Result, "ResultWithNulls"]):
    """Read OSPFv3 LSLIB node, link, and IPv6 prefix records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        if lines.take("Prefix codes: .+"):
            for prefix in (
                "I Identifier",
                "L1/L2 ISIS",
                "a area-ID",
                "c confed-ID/ASN",
                "i if-address",
                "d designated router",
                "e endpoint-ip",
                "di discriminator",
            ):
                lines.require(prefix + ".+")
        result = Result(entries={})
        while m := lines.take(r"(\[\S+\]/\d+)"):
            check_new(result["entries"], m[1], m[0])
            result["entries"][m[1]] = _record(lines)
        if (count := lines.take(rf"Retrieved {NUMBER} entries")) and count[1].isdigit():
            result["retrieved_entries"] = int(count[1])
        if lines.line or not result["entries"]:
            raise ValueError(lines.line or "Missing topology NLRI")
        return result
