"""Parse IOS-XE 'show l2fib bridge-domain detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    DomainId,
    Fields,
    add,
    interface,
    present,
    read_field,
)
from muninn.parsers.iosxe._l2fib import (
    Adjacency,
    OutputList,
    Ports,
    add_port,
    add_unicast,
    entries,
    fib_lines,
    output_list,
)
from muninn.parsers.iosxe._l2route import MacAddress
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_bridge_domain_detail import (
        ShowL2fibBridgeDomainDetailResultWithNulls,
    )


class MulticastPrefix(TypedDict):
    """Incoming interface and output list for a multicast prefix."""

    iif: NotRequired[str]
    adjacency: NotRequired[OutputList]


class BridgeDomain(TypedDict):
    """Bridge domain counts and the tables included in this view."""

    reference_count: NotRequired[int]
    replication_ports_count: NotRequired[int]
    unicast_address_table_size: NotRequired[int]
    ip_multicast_prefix_table_size: NotRequired[int]
    flood_list: NotRequired[OutputList]
    ports: NotRequired[Ports]
    unicast_addresses: NotRequired[dict[MacAddress, Adjacency]]
    multicast_prefixes: NotRequired[
        dict[GroupAddress, dict[SourceAddress, MulticastPrefix]]
    ]


class ShowL2fibBridgeDomainDetailResult(TypedDict):
    """Forwarding information by bridge domain."""

    bridge_domains: dict[DomainId, BridgeDomain]


_FIELDS: Fields = {
    "Reference Count": ("reference_count", int),
    "Replication ports count": ("replication_ports_count", int),
    "Unicast Address table size": ("unicast_address_table_size", int),
    "IP Multicast Prefix table size": ("ip_multicast_prefix_table_size", int),
}

_FLOOD = "Flood List Information"
_PORTS = "Port Information"
_UNICAST = "Unicast Address table information"
_MULTICAST = "IP Multicast Prefix table information"


def _multicast(domain: BridgeDomain, row: str) -> None:
    match = re.fullmatch(
        r"Source: (\S+), Group: (\S+), IIF: (\S+), Adjacency: (.+)", row
    )
    if not match:
        raise ValueError(f"Invalid multicast prefix: {row}")
    entry = MulticastPrefix()
    if present(match[3]):
        entry["iif"] = interface(match[3])
    if present(match[4]):
        try:
            entry["adjacency"] = output_list(match[4])
        except ValueError as exc:
            raise ValueError(f"Invalid multicast prefix: {row}") from exc
    sources = domain.setdefault("multicast_prefixes", {}).setdefault(match[2], {})
    add(sources, match[1], entry, row)


def _domain(body: list[str]) -> BridgeDomain:
    counts: dict[str, object] = {}
    domain = cast(BridgeDomain, counts)
    section = ""
    for row in body:
        if heading := re.fullmatch(r"([^:]+?)\s*:", row):
            section = heading[1]
            if section not in {_FLOOD, _PORTS, _UNICAST, _MULTICAST}:
                raise ValueError(f"Unknown bridge domain section: {row}")
        elif section == _FLOOD:
            add(counts, "flood_list", output_list(row), row)
        elif section == _PORTS:
            add_port(domain.setdefault("ports", {}), row)
        elif section == _UNICAST:
            add_unicast(domain.setdefault("unicast_addresses", {}), row)
        elif section == _MULTICAST:
            _multicast(domain, row)
        else:
            label, sep, value = row.partition(":")
            read_field(counts, _FIELDS, label.strip() + sep + value)
    if not domain:
        raise ValueError(f"Missing bridge domain details: {body}")
    return domain


@register(
    OS.CISCO_IOSXE,
    r"show l2fib bridge-domain (?P<bridge_domain>\d+) table multicast",
    doc_template="show l2fib bridge-domain <bridge-domain> table multicast",
)
@register(
    OS.CISCO_IOSXE,
    r"show l2fib bridge-domain (?P<bridge_domain>\d+) detail",
    doc_template="show l2fib bridge-domain <bridge-domain> detail",
)
class ShowL2fibBridgeDomainDetailParser(
    BaseParser[
        ShowL2fibBridgeDomainDetailResult, "ShowL2fibBridgeDomainDetailResultWithNulls"
    ]
):
    """Parse bridge domain details and multicast prefix tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MAC, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2fibBridgeDomainDetailResult:
        """Read bridge domain details and multicast prefix tables."""
        result = ShowL2fibBridgeDomainDetailResult(bridge_domains={})
        for key, body in entries(fib_lines(output), "Bridge Domain"):
            add(result["bridge_domains"], key, _domain(body), f"Bridge Domain: {key}")
        return result
