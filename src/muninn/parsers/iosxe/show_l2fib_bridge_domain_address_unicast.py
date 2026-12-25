"""Parse IOS-XE 'show l2fib bridge-domain address unicast' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add
from muninn.parsers.iosxe._l2fib import Adjacency, adjacency, entries, fib_lines, fields
from muninn.parsers.iosxe._l2route import MacAddress
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_bridge_domain_address_unicast import (
        ShowL2fibBridgeDomainAddressUnicastResultWithNulls,
    )


class UnicastEntry(TypedDict):
    """Forwarding state and counters of a MAC address."""

    reference_count: NotRequired[int]
    epoch: NotRequired[int]
    producer: NotRequired[str]
    flags: NotRequired[list[str]]
    adjacency: NotRequired[Adjacency]
    pd_adjacency: NotRequired[Adjacency]
    packets: NotRequired[int]
    bytes: NotRequired[int]


class ShowL2fibBridgeDomainAddressUnicastResult(TypedDict):
    """Unicast address details by MAC address."""

    mac_addresses: dict[MacAddress, UnicastEntry]


_FIELDS: Fields = {
    "Reference Count": ("reference_count", int),
    "Epoch": ("epoch", int),
    "Producer": ("producer", str),
    "Adjacency": ("adjacency", adjacency),
    "PD Adjacency": ("pd_adjacency", adjacency),
    "Packets": ("packets", int),
    "Bytes": ("bytes", int),
}


@register(
    OS.CISCO_IOSXE,
    r"show l2fib bridge-domain (?P<bridge_domain>\d+) address unicast "
    rf"(?P<mac_address>{MAC_ADDRESS})",
    doc_template=(
        "show l2fib bridge-domain <bridge-domain> address unicast <mac-address>"
    ),
)
class ShowL2fibBridgeDomainAddressUnicastParser(
    BaseParser[
        ShowL2fibBridgeDomainAddressUnicastResult,
        "ShowL2fibBridgeDomainAddressUnicastResultWithNulls",
    ]
):
    """Parse unicast forwarding details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2fibBridgeDomainAddressUnicastResult:
        """Read unicast forwarding details."""
        result = ShowL2fibBridgeDomainAddressUnicastResult(mac_addresses={})
        for mac, body in entries(fib_lines(output), "MAC Address", MAC_ADDRESS):
            values, flags = fields(body, _FIELDS, "Flags")
            entry = cast(UnicastEntry, values)
            if flags:
                entry["flags"] = flags
            add(result["mac_addresses"], mac, entry, f"MAC Address: {mac}")
        return result
