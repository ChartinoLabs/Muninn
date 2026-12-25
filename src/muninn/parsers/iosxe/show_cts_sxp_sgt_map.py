"""Parse IOS-XE show cts sxp sgt-map and brief output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import IP_ADDRESS, NUMBER, Lines, has_value
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_sxp_sgt_map import ShowCtsSxpSgtMapResultWithNulls


MappingAddress = Annotated[str, SchemaDoc("IP address mapped to a security group.")]

InstanceId = Annotated[
    str, SchemaDoc("SXP instance number, or the peer IP if no number is reported.")
]


class Instance(TypedDict):
    """Learning information for one instance of an IP-SGT mapping."""

    source: NotRequired[str]
    peer_ip: NotRequired[str]
    status: NotRequired[str]
    sequence_number: NotRequired[int]
    peer_sequence: NotRequired[str]


class Mapping(TypedDict):
    """Security group and any reported SXP instances."""

    sgt: NotRequired[int]
    sgt_name: NotRequired[str]
    instances: NotRequired[dict[InstanceId, Instance]]


class ShowCtsSxpSgtMapResult(TypedDict):
    """SXP node identifiers and mappings by address family and IP."""

    node_id_type: str
    node_id: str
    node_ip: str
    ipv6_node_id_type: NotRequired[str]
    ipv6_node_id: NotRequired[str]
    mappings: dict[AddressFamily, dict[MappingAddress, Mapping]]
    total_mappings: NotRequired[int]


def _details(lines: Lines, mapping: Mapping, row: str) -> None:
    entry = Instance()
    if source := lines.value(r"source\s*:\s*(.+);"):
        entry["source"] = source
    if peer := lines.value(r"Peer IP\s*:\s*(.+);"):
        entry["peer_ip"] = peer
    instance = lines.value(rf"Ins Num\s*:\s*{NUMBER};") or peer
    if status := lines.value(r"Status\s*:\s*(.+);"):
        entry["status"] = status
    if (sequence := lines.number(r"Seq Num\s*:\s*(.+)")) is not None:
        entry["sequence_number"] = sequence
    if peers := lines.value(r"Peer Seq:\s*(.+)"):
        entry["peer_sequence"] = peers
    if instance:
        instances = mapping.setdefault("instances", {})
        if instance in instances:
            raise ValueError(f"Duplicate SXP instance {instance} for {row}")
        instances[instance] = entry
    elif entry:
        raise ValueError(
            f"Missing SXP instance identifier for {row}: {lines.next_line}"
        )
    elif "instances" in mapping:
        raise ValueError(f"Duplicate SXP mapping: {row}")


def _mappings(lines: Lines, result: ShowCtsSxpSgtMapResult) -> None:
    if lines.take("There are no IP-SGT Mappings"):
        return
    lines.expect("IP-SGT Mappings as follows:")
    while row := lines.take(
        rf"(IPv[46]),SGT:\s*<({IP_ADDRESS})\s*,\s*{NUMBER}(?::([^>]+))?>"
    ):
        addresses = result["mappings"].setdefault(row[1], {})
        entry = Mapping()
        if row[3]:
            entry["sgt"] = int(row[3])
        if row[4] and has_value(row[4]):
            entry["sgt_name"] = row[4]
        mapping = addresses.setdefault(row[2], entry)
        if mapping is not entry and (
            "instances" not in mapping
            or mapping.get("sgt") != entry.get("sgt")
            or mapping.get("sgt_name") != entry.get("sgt_name")
        ):
            raise ValueError(f"Duplicate SXP mapping: {row[0]}")
        _details(lines, mapping, row[0])
    if (total := lines.number(r"Total number of IP-SGT Mappings: (.+)")) is not None:
        result["total_mappings"] = total
    elif not result["mappings"]:
        raise ValueError(f"Missing SXP mappings: {lines.next_line}")


@register(
    OS.CISCO_IOSXE,
    r"show cts sxp sgt-map vrf (?P<vrf>[^\s|]+) brief",
    doc_template="show cts sxp sgt-map vrf <vrf> brief",
)
@register(OS.CISCO_IOSXE, "show cts sxp sgt-map brief")
@register(
    OS.CISCO_IOSXE,
    r"show cts sxp sgt-map vrf (?P<vrf>[^\s|]+)",
    doc_template="show cts sxp sgt-map vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show cts sxp sgt-map")
class ShowCtsSxpSgtMapParser(
    BaseParser[ShowCtsSxpSgtMapResult, "ShowCtsSxpSgtMapResultWithNulls"]
):
    """Parse show cts sxp sgt-map."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsSxpSgtMapResult:
        """Preserve printed node IDs even when there are no mappings."""
        lines = Lines.cts(output, r"show cts sxp sgt-map(?: vrf [^\s|]+)?(?: brief)?")
        node = lines.expect(
            rf"SXP Node ID\(([^)]+)\):\s*(0x[\da-fA-F]+)\(({IPV4_ADDRESS})\)"
        )
        result = ShowCtsSxpSgtMapResult(
            node_id_type=node[1], node_id=node[2], node_ip=node[3], mappings={}
        )
        if ipv6 := lines.take(r"SXP IPv6 Node ID\(([^)]+)\):\s*(\S*)"):
            result["ipv6_node_id_type"] = ipv6[1]
            if has_value(ipv6[2]):
                result["ipv6_node_id"] = ipv6[2]
        _mappings(lines, result)
        lines.finish()
        return result
