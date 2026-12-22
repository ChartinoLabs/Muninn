"""Parse IOS-XR `show arp detail`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_arp_detail import ShowArpDetailResultWithNulls

NodeLocation = Annotated[str, SchemaDoc("Node location.")]
ArpAddress = Annotated[str, SchemaDoc("IPv4 address in the ARP table.")]


class ArpEntry(TypedDict):
    """Address resolution details."""

    age: NotRequired[str]
    mac_address: NotRequired[str]
    state: str
    flag: NotRequired[str]
    type: str


class ShowArpDetailResult(TypedDict):
    """ARP entries by node, address and interface."""

    nodes: dict[NodeLocation, dict[ArpAddress, dict[InterfaceName, ArpEntry]]]


_NODE = re.compile(r"\d+/\w+/CPU\d+")


def _entry(fields: list[str]) -> tuple[str, ArpEntry]:
    age, mac, state, flag, kind, interface = fields
    entry = ArpEntry(
        state=state,
        type=kind,
    )
    if age not in {"-", "N/A", "None"}:
        entry["age"] = age
    if mac not in {"-", "N/A", "None"}:
        if not MAC_ADDRESS_RE.fullmatch(mac):
            raise ValueError(f"Invalid ARP MAC: {mac}")
        entry["mac_address"] = mac
    if flag not in {"-", "N/A", "None"}:
        entry["flag"] = flag
    return canonical_interface_name(interface, os=OS.CISCO_IOSXR), entry


@register(
    OS.CISCO_IOSXR,
    r"show arp(?: vrf (?P<vrf>\S+))? detail",
    doc_template="show arp [vrf <vrf>] detail",
)
class ShowArpDetailParser(
    BaseParser[ShowArpDetailResult, "ShowArpDetailResultWithNulls"]
):
    """Parse show arp detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpDetailResult:
        """Extract arp detail data."""
        nodes: dict[str, dict[str, dict[str, ArpEntry]]] = {}
        node = ""
        for raw in output.splitlines():
            fields = raw.split()
            if _NODE.fullmatch(raw.strip()):
                node = raw.strip()
            elif fields[:2] == ["Address", "Age"] and node:
                nodes.setdefault(node, {})
            elif fields and IPV4_ADDRESS_RE.fullmatch(fields[0]):
                address = fields[0]
                if not node:
                    raise ValueError(f"Missing ARP node: {address}")
                name, entry = _entry(fields[1:])
                interfaces = nodes.setdefault(node, {}).setdefault(address, {})
                if name in interfaces:
                    raise ValueError(f"Duplicate ARP address: {address} on {name}")
                interfaces[name] = entry
        if not nodes:
            raise ValueError("Missing ARP table")
        return {"nodes": nodes}
