"""Parse IOS-XE show lslib producer all lscache links detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, labeled_field
from muninn.parsers.iosxe._ospf import NUMBER, reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lslib_producer_all_lscache_links_detail import (
        ShowLslibProducerAllLscacheLinksDetailResultWithNulls,
    )


ProducerHandle = Annotated[str, SchemaDoc("Producer handle.")]
NodeId = Annotated[str, SchemaDoc("ISO node ID from the node descriptor.")]
LinkId = Annotated[str, SchemaDoc("Link ID from the link descriptor.")]
Group = Annotated[str, SchemaDoc("Link attribute group.")]
Sid = Annotated[str, SchemaDoc("Adjacency SID value.")]


class NodeDescriptor(TypedDict, total=False):
    """Routing information identifying one endpoint."""

    as_number: str
    bgp_identifier: str
    iso_node_id: str
    area_id: str
    router_id_ipv4: str


class LinkDescriptor(TypedDict, total=False):
    """Link ID and addressing."""

    link_id: str
    local_interface_address_ipv4: str
    neighbor_interface_address_ipv4: str


class LanSid(TypedDict):
    """LAN adjacency flags and neighbor."""

    flags: str
    neighbor: str


class LinkAttributes(TypedDict, total=False):
    """Merged attributes or the contribution from a single group."""

    internal_flags: str
    metric: int
    admin_group: str
    max_link_bw_kbits_sec: int
    max_reserv_link_bw_kbits_sec: int
    max_unreserv_link_bw_kbits_sec: list[int]
    te_default_metric: int
    link_protection_type: str
    mpls_proto_mask: str
    srlg: list[int]
    opaque_link_attr: list[str]
    link_name: str
    adj_sids: dict[Sid, str]
    lan_adj_sids: dict[Sid, LanSid]
    extended_admin_group: list[str]
    link_delay_us: int
    link_delay_flag: str
    min_delay_us: int
    max_delay_us: int
    delay_variation_us: int
    link_loss_percent: str
    link_loss_flag: str
    residual_bw_kbits_sec: int
    available_bw_kbits_sec: int
    utilized_bw_kbits_sec: int


class LinkEntry(TypedDict):
    """One cached link with local and remote node descriptors."""

    type: str
    protocol: str
    identifier: str
    local_node: NodeDescriptor
    remote_node: NodeDescriptor
    link_descriptor: LinkDescriptor
    internal_flags: NotRequired[str]
    action: NotRequired[str]
    merged_link_attributes: NotRequired[LinkAttributes]
    attribute_groups: NotRequired[dict[Group, LinkAttributes]]


class Producer(TypedDict):
    """Links identified by the producer's link IDs."""

    name: str
    links: dict[LinkId, LinkEntry]


class ShowLslibProducerAllLscacheLinksDetailResult(TypedDict, total=False):
    """Producer records and links identified only by their node pair."""

    producers: dict[ProducerHandle, Producer]
    links: dict[NodeId, dict[NodeId, LinkEntry]]


_PRODUCER = r"Producer Handle: (\S+) Producer Name: (\S+)"
_SECTION = (
    r"(Local Node Descriptor|Remote Node Descriptor|Link Descriptor|"
    r"Merged Link Attributes|Link Attributes of Group (\S+)):"
)
_NODE = {
    "AS Number": "as_number",
    "BGP Identifier": "bgp_identifier",
    "ISO Node ID": "iso_node_id",
    "Area ID": "area_id",
    "Router ID IPv4": "router_id_ipv4",
}
_DESCRIPTOR = {
    "Link ID": "link_id",
    "Local Interface Address IPv4": "local_interface_address_ipv4",
    "Neighbor Interface Address IPv4": "neighbor_interface_address_ipv4",
}
_FIELDS = {
    "Internal flags": "internal_flags",
    "Admin-group": "admin_group",
    "Link-protection-type": "link_protection_type",
    "MPLS-proto-mask": "mpls_proto_mask",
    "Link-name": "link_name",
}
_NUMBERS = {
    "Metric": "metric",
    "Max-link-bw (kbits/sec)": "max_link_bw_kbits_sec",
    "Max-reserv-link-bw (kbits/sec)": "max_reserv_link_bw_kbits_sec",
    "TE-default-metric": "te_default_metric",
    "Delay-variation (us)": "delay_variation_us",
    "Residual-bw (kbits/sec)": "residual_bw_kbits_sec",
    "Available-bw (kbits/sec)": "available_bw_kbits_sec",
    "Utilized-bw (kbits/sec)": "utilized_bw_kbits_sec",
}
_LISTS = {
    "SRLG:": "srlg",
    "Opaque-link-attr:": "opaque_link_attr",
    "ADJ-SID:": "adj_sids",
    "LAN-ADJ-SID:": "lan_adj_sids",
    "Max-unreserv-link-bw (kbits/sec):": "max_unreserv_link_bw_kbits_sec",
    "Extended Admin-group:": "extended_admin_group",
}


def _sid(entries: dict, key: str, line: str) -> None:
    match = re.fullmatch(r"(\d+)\((0x[\da-fA-F]+)\)(?:\(([^()]+)\))?", line)
    if not match or bool(match[3]) != (key == "lan_adj_sids"):
        raise ValueError(f"Invalid adjacency SID: {line}")
    if match[3]:
        add(entries, match[1], LanSid(flags=match[2], neighbor=match[3]), line)
    else:
        add(entries, match[1], match[2], line)


def _continuation(entry: dict, key: str, line: str) -> None:
    if key in {"adj_sids", "lan_adj_sids"}:
        _sid(entry[key], key, line)
    elif key in {"extended_admin_group", "opaque_link_attr"}:
        tokens = line.split(".") if key == "opaque_link_attr" else line.split()
        if not all(re.fullmatch(r"0x[\da-fA-F]+", t) for t in tokens):
            raise ValueError(f"Invalid hexadecimal attribute: {line}")
        entry[key].extend(tokens)
    elif all(t.isdecimal() for t in line.split()):
        entry[key].extend(map(int, line.split()))
    else:
        raise ValueError(f"Invalid numeric attribute: {line}")


_MEASUREMENTS = (
    re.compile(
        rf"Link-delay \(us\): (?P<link_delay_us>{NUMBER}) \((?P<link_delay_flag>\S+)\)"
    ),
    re.compile(
        rf"Min-delay \(us\): (?P<min_delay_us>{NUMBER}) "
        rf"Max-delay \(us\): (?P<max_delay_us>{NUMBER})"
    ),
    re.compile(
        r"Link-loss \(%\): (?P<link_loss_percent>.+) \((?P<link_loss_flag>\S+)\)"
    ),
)


def _attribute(entry: dict, line: str) -> None:
    for pattern in _MEASUREMENTS:
        if match := pattern.fullmatch(line):
            for key, value in match.groupdict().items():
                if reported(value):
                    add(entry, key, int(value) if key.endswith("_us") else value, line)
            return
    labeled_field(entry, line, {**_FIELDS, **_NUMBERS}, set(_NUMBERS.values()))


def _attributes(lines: list[str]) -> dict:
    entry: dict = {}
    key = None
    for line in lines:
        if line in _LISTS:
            key = _LISTS[line]
            add(entry, key, {} if key.endswith("_sids") else [], line)
        elif key and ":" not in line:
            _continuation(entry, key, line)
        else:
            key = None
            _attribute(entry, line)
    return entry


def _descriptor(entry: dict, lines: list[str]) -> None:
    descriptor: dict = {}
    for line in lines:
        if line.partition(":")[0] in _DESCRIPTOR:
            labeled_field(descriptor, line, _DESCRIPTOR, set())
        else:
            labeled_field(
                entry,
                line,
                {"Internal flags": "internal_flags", "Action": "action"},
                set(),
            )
    add(entry, "link_descriptor", descriptor, "Link Descriptor")


def _link(header: re.Match[str], lines: list[str]) -> LinkEntry:
    entry: dict = {"type": header[1]}
    start = next(
        (i for i, row in enumerate(lines) if row.endswith("Descriptor:")), len(lines)
    )
    for line in lines[:start]:
        labeled_field(
            entry, line, {"Protocol": "protocol", "Identifier": "identifier"}, set()
        )
    for section, rows in blocks(lines[start:], _SECTION):
        if section[2]:
            add(
                entry.setdefault("attribute_groups", {}),
                section[2],
                _attributes(rows),
                section[0],
            )
        elif section[1] == "Merged Link Attributes":
            add(entry, "merged_link_attributes", _attributes(rows), section[0])
        elif section[1] == "Link Descriptor":
            _descriptor(entry, rows)
        else:
            node: dict = {}
            for line in rows:
                labeled_field(node, line, _NODE, set())
            key = "local_node" if section[1].startswith("Local") else "remote_node"
            add(entry, key, node, section[0])
    if (
        not {"protocol", "identifier", "local_node", "remote_node", "link_descriptor"}
        <= entry.keys()
    ):
        raise ValueError(f"Incomplete link: {lines}")
    return cast(LinkEntry, entry)


def _producer(name: str, lines: list[str]) -> Producer:
    producer = Producer(name=name, links={})
    for header, rows in blocks(lines, r"Type: (.+)"):
        entry = _link(header, rows)
        if not (link_id := entry["link_descriptor"].get("link_id")):
            raise ValueError(f"Missing link identifier: {rows}")
        add(producer["links"], link_id, entry, f"Link ID: {link_id}")
    return producer


@register(OS.CISCO_IOSXE, "show lslib producer all lscache links detail")
class ShowLslibProducerAllLscacheLinksDetailParser(
    BaseParser[
        ShowLslibProducerAllLscacheLinksDetailResult,
        "ShowLslibProducerAllLscacheLinksDetailResultWithNulls",
    ]
):
    """Parse show lslib producer all lscache links detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLslibProducerAllLscacheLinksDetailResult:
        """Read the reported lslib producer all lscache links detail data."""
        lines = cli_lines(output)
        result = ShowLslibProducerAllLscacheLinksDetailResult()
        if lines and lines[0].startswith("Producer Handle:"):
            for header, body in blocks(lines, _PRODUCER):
                add(
                    result.setdefault("producers", {}),
                    header[1],
                    _producer(header[2], body),
                    header[0],
                )
        else:
            for header, body in blocks(lines, r"Type: (.+)"):
                entry = _link(header, body)
                local = entry["local_node"].get("iso_node_id")
                remote = entry["remote_node"].get("iso_node_id")
                if not local or not remote:
                    raise ValueError(f"Missing node IDs: {body}")
                links = result.setdefault("links", {}).setdefault(local, {})
                add(links, remote, entry, f"{local} to {remote}")
        if not result:
            raise ValueError("Missing cache links")
        return result
