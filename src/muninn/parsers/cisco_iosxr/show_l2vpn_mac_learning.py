"""Parse IOS-XR show l2vpn mac-learning."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS, SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import InterfaceName, NodeLocation, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_evpn_ethernet_segment import is_address
from .show_evpn_evi_mac_detail import MacAddress

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_mac_learning import ResultWithNulls


TopologyId = Annotated[str, SchemaDoc("MAC learning topology ID.")]


class LearnedMac(TypedDict):
    """One learned MAC at a producer and next hop."""

    next_hop: str
    ip_addresses: NotRequired[list[str]]


class Result(TypedDict):
    """MAC learning entries by topology, MAC, producer, and next hop."""

    topologies: dict[
        TopologyId,
        dict[MacAddress, dict[NodeLocation, dict[InterfaceName, LearnedMac]]],
    ]


def _add_row(result: Result, row: re.Match[str], unbound: set[tuple[str, ...]]) -> None:
    topology, producer, hop, mac, ip = row.groups()
    name = canonical_interface_name(hop, os=OS.CISCO_IOSXR)
    hops = (
        result["topologies"]
        .setdefault(topology, {})
        .setdefault(mac, {})
        .setdefault(producer, {})
    )
    entry = hops.setdefault(name, LearnedMac(next_hop=name))
    if not ip or placeholder(ip):
        key = (topology, mac, producer, name)
        if key in unbound:
            raise ValueError(row[0])
        unbound.add(key)
        return
    addresses = entry.setdefault("ip_addresses", [])
    if not is_address(ip) or ip in addresses:
        raise ValueError(row[0])
    addresses.append(ip)


@register(
    OS.CISCO_IOSXR,
    r"show l2vpn mac-learning (?P<mac_type>[^\s|]+) all location (?P<location>[^\s|]+)",
    doc_template="show l2vpn mac-learning <mac-type> all location <location>",
)
class ShowL2vpnMacLearningParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show l2vpn mac-learning."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Collect all IP bindings for each learned MAC."""
        # A long next hop may push the MAC onto a continuation line.
        output = re.sub(
            rf"({INTERFACE_NAME})[ \t]*\r?\n\s*(?={MAC_ADDRESS})", r"\1 ", output
        )
        lines = l2_lines(output)
        lines.require(r"Topo ID\s+Producer\s+Next Hop\(s\)\s+Mac Address\s+IP Address")
        lines.take(SEPARATOR_DASH_SPACE)
        result = Result(topologies={})
        unbound: set[tuple[str, ...]] = set()
        while lines.line:
            row = lines.require(
                rf"(\d+)\s+(\S+)\s+({INTERFACE_NAME})\s+({MAC_ADDRESS})(?:\s+(\S+))?"
            )
            _add_row(result, row, unbound)
        if not result["topologies"]:
            raise ValueError("Missing MAC learning entries")
        return result
