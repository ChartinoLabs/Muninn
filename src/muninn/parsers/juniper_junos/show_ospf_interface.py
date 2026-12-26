"""Parse Junos show ospf interface output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import (
    NUMBER,
    PLACEHOLDER,
    TopologyName,
    apply_match,
    insert,
    lines,
    read_fields,
    unwrapped,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_interface import (
        ShowOspfInterfaceResultWithNulls,
    )


class InterfaceTopology(TypedDict):
    """Cost and passive status within one topology."""

    topology_id: str
    cost: NotRequired[int]
    passive: NotRequired[bool]


class OspfInterfaceEntry(TypedDict):
    """An interface row with optional OSPF or OSPF3 details."""

    interface: str
    state: str
    area: str
    dr_id: NotRequired[str]
    bdr_id: NotRequired[str]
    neighbors: NotRequired[int]
    type: NotRequired[str]
    address: NotRequired[str]
    mask: NotRequired[str]
    prefix_length: NotRequired[int]
    interface_index: NotRequired[int]
    mtu: NotRequired[int]
    cost: NotRequired[int]
    priority: NotRequired[int]
    dr_address: NotRequired[str]
    bdr_address: NotRequired[str]
    adjacency_count: NotRequired[int]
    router_lsa_id: NotRequired[str]
    passive: NotRequired[bool]
    hello: NotRequired[int]
    dead: NotRequired[int]
    retransmit: NotRequired[int]
    stub_type: NotRequired[str]
    auth_type: NotRequired[str]
    protection_type: NotRequired[str]
    post_convergence_protection: NotRequired[str]
    fate_sharing: NotRequired[str]
    srlg: NotRequired[str]
    node_cost: NotRequired[int]
    topologies: NotRequired[dict[TopologyName, InterfaceTopology]]


class ShowOspfInterfaceResult(TypedDict):
    """OSPF interfaces by logical interface name."""

    interfaces: dict[InterfaceName, OspfInterfaceEntry]


_HEADER = "Interface State Area DR ID BDR ID Nbrs"
_WRAPPED = re.compile(r"[A-Za-z]\S*\d")
_ROUTER = rf"(?:{IPV4_ADDRESS}|{PLACEHOLDER})"
_ROW = re.compile(
    # The interface column is 20 characters wide, including padding.
    rf"(\S{{19}}\d(?=\S)|\S+\s+)(\S+)\s+({IPV4_ADDRESS})"
    rf"(?:\s+(?P<dr_id>{_ROUTER}))?(?:\s+(?P<bdr_id>{_ROUTER}))?"
    rf"(?:\s+(?P<neighbors>{NUMBER}))?"
)
_NUMBERS = {
    "mtu",
    "cost",
    "priority",
    "prefix_length",
    "interface_index",
    "adjacency_count",
    "hello",
    "dead",
    "retransmit",
    "node_cost",
}
_DETAILS = (
    re.compile(
        r"Type: (?P<type>\S+), Address: (?P<address>\S+), Mask: (?P<mask>\S+), "
        rf"MTU: (?P<mtu>{NUMBER}), Cost: (?P<cost>{NUMBER})"
    ),
    re.compile(rf"Address (?P<address>\S+), Prefix-length (?P<prefix_length>{NUMBER})"),
    re.compile(
        rf"OSPF3-Intf-index (?P<interface_index>{NUMBER}), Type (?P<type>\S+), "
        rf"MTU (?P<mtu>{NUMBER}), Cost (?P<cost>{NUMBER})"
        rf"(?:, Priority (?P<priority>{NUMBER}))?"
    ),
    re.compile(rf"DR addr: (?P<dr_address>\S+), Priority: (?P<priority>{NUMBER})"),
    re.compile(r"DR addr (?P<dr_address>\S+)(?:, BDR addr (?P<bdr_address>\S+))?"),
    re.compile(
        rf"Adj count: (?P<adjacency_count>{NUMBER})"
        r"(?:, Router LSA ID: (?P<router_lsa_id>[^, ]+))?"
        r"(?:, (?P<passive>Passive))?"
    ),
    re.compile(
        rf"Hello:? (?P<hello>{NUMBER}), Dead:? (?P<dead>{NUMBER}), "
        rf"ReXmit:? (?P<retransmit>{NUMBER}), (?P<stub_type>.+)"
    ),
    re.compile(r"Auth type: (?P<auth_type>.+)"),
    re.compile(r"Protection type: (?P<protection_type>.+)"),
    re.compile(
        r"Post convergence protection: (?P<post_convergence_protection>\S+), "
        r"Fate sharing: (?P<fate_sharing>\S+), SRLG: (?P<srlg>\S+), "
        rf"Node cost: (?P<node_cost>{NUMBER})"
    ),
)
_TOPOLOGY = re.compile(rf"Topology (\S+) \(ID (\d+)\) -> (Passive, )?Cost: ({NUMBER})")


def _detail(entry: OspfInterfaceEntry, line: str) -> None:
    if match := _TOPOLOGY.fullmatch(line):
        topology: InterfaceTopology = {"topology_id": match[2]}
        if match[4].isdecimal():
            topology["cost"] = int(match[4])
        if match[3]:
            topology["passive"] = True
        insert(entry.setdefault("topologies", {}), match[1], topology, line)
    elif not read_fields(entry, line, _DETAILS, _NUMBERS):
        raise ValueError(f"Unexpected OSPF interface detail: {line}")


@register(OS.JUNIPER_JUNOS, "show ospf3 interface extensive")
@register(OS.JUNIPER_JUNOS, "show ospf3 interface")
@register(OS.JUNIPER_JUNOS, "show ospf interface extensive")
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface (?P<interface>[^\s|]+) detail instance (?P<instance>[^\s|]+)",
    doc_template="show ospf interface <interface> detail instance <instance>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface detail instance (?P<instance>[^\s|]+)",
    doc_template="show ospf interface detail instance <instance>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface (?P<interface>(?!instance\b)[^\s|]+) detail",
    doc_template="show ospf interface <interface> detail",
)
@register(OS.JUNIPER_JUNOS, "show ospf interface detail")
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface brief instance (?P<instance>[^\s|]+)",
    doc_template="show ospf interface brief instance <instance>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface (?P<interface>(?!instance\b)[^\s|]+) brief",
    doc_template="show ospf interface <interface> brief",
)
@register(OS.JUNIPER_JUNOS, "show ospf interface brief")
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface instance (?P<instance>[^\s|]+)",
    doc_template="show ospf interface instance <instance>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ospf interface (?P<interface>[^\s|]+)",
    doc_template="show ospf interface <interface>",
)
@register(OS.JUNIPER_JUNOS, "show ospf interface")
class ShowOspfInterfaceParser(
    BaseParser[ShowOspfInterfaceResult, "ShowOspfInterfaceResultWithNulls"]
):
    """Parse Junos OSPF and OSPF3 interface tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfInterfaceResult:
        """Associate each detail block with its preceding interface."""
        interfaces: dict[str, OspfInterfaceEntry] = {}
        entry = None
        for line in unwrapped(lines(output), _WRAPPED):
            if " ".join(line.split()) == _HEADER:
                entry = None
            elif match := _ROW.fullmatch(line):
                name = canonical_interface_name(match[1].rstrip(), os=OS.JUNIPER_JUNOS)
                entry = OspfInterfaceEntry(
                    interface=name, state=match[2], area=match[3]
                )
                apply_match(entry, match, {"neighbors"})
                # A lone router ID in the second 16-character column is the BDR.
                if (
                    "dr_id" in entry
                    and match["bdr_id"] is None
                    and match.start("dr_id") - match.start(3) >= 32
                ):
                    entry["bdr_id"] = entry.pop("dr_id")
                insert(interfaces, name, entry, line)
            elif entry is not None:
                _detail(entry, line)
            else:
                raise ValueError(f"Unexpected OSPF interface row: {line}")
        if not interfaces:
            raise ValueError("No OSPF interfaces found")
        return {"interfaces": interfaces}
