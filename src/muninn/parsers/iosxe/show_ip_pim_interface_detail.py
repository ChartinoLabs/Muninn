"""Parse IOS-XE show ip pim interface detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, read_fields, unset
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_interface_detail import (
        ShowIpPimInterfaceDetailResultWithNulls,
    )


class Interface(TypedDict):
    """Interface state, multicast switching, and PIM parameters."""

    status: NotRequired[str]
    line_protocol: NotRequired[str]
    internet_address: NotRequired[str]
    internet_protocol_processing: NotRequired[str]
    multicast_switching: NotRequired[str]
    multicast_packets_in: NotRequired[int]
    multicast_packets_out: NotRequired[int]
    ttl_threshold: NotRequired[int]
    pim: NotRequired[str]
    version: NotRequired[int]
    mode: NotRequired[str]
    designated_router: NotRequired[str]
    designated_router_local: NotRequired[bool]
    neighbor_count: NotRequired[int]
    neighbor_filter: NotRequired[str]
    hello_query_interval_seconds: NotRequired[int]
    hello_packets_in: NotRequired[int]
    hello_packets_out: NotRequired[int]
    join_prune_interval_seconds: NotRequired[int]
    state_refresh_processing: NotRequired[str]
    state_refresh_origination: NotRequired[str]
    nbma_mode: NotRequired[str]
    atm_multipoint_signalling: NotRequired[str]
    domain_border: NotRequired[str]
    neighbors_rpf_proxy_capable: NotRequired[str]
    bfd: NotRequired[str]
    non_dr_join: NotRequired[str]
    multicast_tagswitching: NotRequired[str]


class ShowIpPimInterfaceDetailResult(TypedDict):
    """PIM details by interface."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = re.compile(rf"({INTERFACE_NAME}) is (.+), line protocol is (.+)")
_FIELDS = (
    r"Internet address is (?P<internet_address>.+)",
    r"Internet protocol processing: (?P<internet_protocol_processing>.+)",
    r"Multicast switching: (?P<multicast_switching>.+)",
    r"Multicast packets in/out: (?P<multicast_packets_in>(?i:n/a)|[^/ ]+)/"
    r"(?P<multicast_packets_out>(?i:n/a)|[^/ ]+)",
    r"Multicast TTL threshold: (?P<ttl_threshold>.+)",
    r"PIM: (?P<pim>.+)",
    r"PIM version: (?P<version>.+), mode: (?P<mode>.+)",
    r"PIM DR: (?P<designated_router>.+)",
    r"PIM neighbor count: (?P<neighbor_count>.+)",
    r"PIM neighbor filter: (?P<neighbor_filter>.+)",
    r"PIM Hello/Query interval: (?P<hello_query_interval_seconds>.+) seconds",
    r"PIM Hello packets in/out: (?P<hello_packets_in>(?i:n/a)|[^/ ]+)/"
    r"(?P<hello_packets_out>(?i:n/a)|[^/ ]+)",
    r"PIM J/P interval: (?P<join_prune_interval_seconds>.+) seconds",
    r"PIM State-Refresh processing: (?P<state_refresh_processing>.+)",
    r"PIM State-Refresh origination: (?P<state_refresh_origination>.+)",
    r"PIM NBMA mode: (?P<nbma_mode>.+)",
    r"PIM ATM multipoint signalling: (?P<atm_multipoint_signalling>.+)",
    r"PIM domain border: (?P<domain_border>.+)",
    r"PIM neighbors rpf proxy capable: (?P<neighbors_rpf_proxy_capable>.+)",
    r"PIM BFD: (?P<bfd>.+)",
    r"PIM Non-DR-Join: (?P<non_dr_join>.+)",
    r"Multicast Tagswitching: (?P<multicast_tagswitching>.+)",
)
_NUMERIC = {
    "multicast_packets_in",
    "multicast_packets_out",
    "ttl_threshold",
    "version",
    "neighbor_count",
    "hello_query_interval_seconds",
    "hello_packets_in",
    "hello_packets_out",
    "join_prune_interval_seconds",
}


@register(
    OS.CISCO_IOSXE,
    r"show ip pim vrf (?P<vrf>[^\s|]+) interface detail",
    doc_template="show ip pim vrf <vrf> interface detail",
)
@register(OS.CISCO_IOSXE, "show ip pim interface detail")
class ShowIpPimInterfaceDetailParser(
    BaseParser[
        ShowIpPimInterfaceDetailResult, "ShowIpPimInterfaceDetailResultWithNulls"
    ]
):
    """Parse PIM interface details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimInterfaceDetailResult:
        """Keep short interface blocks when IP processing is disabled."""
        interfaces: dict[str, Interface] = {}
        fields: dict[str, object] | None = None
        for line in content_lines(output):
            if match := _HEADER.fullmatch(line):
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
                if name in interfaces:
                    raise ValueError(f"Duplicate PIM interface: {line}")
                fields = {}
                if not unset(match[2]):
                    fields["status"] = match[2]
                if not unset(match[3]):
                    fields["line_protocol"] = match[3]
                interfaces[name] = cast(Interface, fields)
            elif fields is not None:
                if line.startswith("PIM DR:") and line.endswith(" (this system)"):
                    fields["designated_router_local"] = True
                    line = line.removesuffix(" (this system)")
                read_fields(fields, line, _FIELDS, _NUMERIC)
            else:
                raise ValueError(f"Expected PIM interface: {line}")
        if not interfaces:
            raise ValueError("No PIM interfaces found")
        return {"interfaces": interfaces}
