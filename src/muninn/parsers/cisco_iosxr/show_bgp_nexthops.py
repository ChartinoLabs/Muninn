"""Parse IOS-XR show bgp [vrf <vrf>] nexthops <ip-address>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli_lines import fields, placeholder
from ._routing_fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_nexthops import ResultWithNulls

NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]


class Nexthop(TypedDict, total=False):
    """BGP resolution and reference information."""

    nexthop_id: str
    version: str
    flags: str
    handle: str
    tree_nexthop_handle: str
    nexthop_sync_slot: int
    orr_afi_bits: str
    encapsulations: list[str]
    linked_nexthop_count: int
    firsthop_interface_handle: str
    gateway_table_id: str
    gateway_flags: str
    gateway_handle: str
    gateway_status: str
    gateway_route_type: str
    prefix_length: int
    resolving_route: str
    protocol: str
    paths: int
    rib_nexthop_id: str
    status: list[str]
    metric: int
    registration: str
    completed: str
    critical_events: int
    non_critical_events: int
    last_received: str
    last_received_type: str
    last_gateway_update: str
    reference_count: int
    active_tables: list[str]
    metrics: list[str]
    reference_counts: list[int]
    interface_handle: str
    attribute_reference_count: int


class Result(TypedDict):
    """Next hops by VRF and address."""

    vrfs: dict[VrfName, dict[NextHopAddress, Nexthop]]


_FIELDS = {
    "Nexthop ID:": r"(?P<nexthop_id>\S+), Version: (?P<version>\S+)",
    "Nexthop Handle:": r"(?P<handle>\S+)",
    "Firsthop interface handle ": r"(?P<firsthop_interface_handle>\S+)",
    "Gateway TBL Id:": (
        r"(?P<gateway_table_id>\S+)\s+Gateway Flags: "
        r"(?P<gateway_flags>.+)"
    ),
    "Gateway Handle:": r"(?P<gateway_handle>\S+)",
    "Gateway:": (
        r"(?P<gateway_status>[^,]+), (?P<gateway_route_type>[^,]+), "
        r"prefix length (?P<prefix_length>\d+)"
    ),
    "Resolving Route:": r"(?P<resolving_route>\S+) \((?P<protocol>.+)\)",
    "Paths:": r"(?P<paths>\d+)",
    "RIB Nexhop ID:": r"(?P<rib_nexthop_id>\S+)",
    "Metric:": r"(?P<metric>\d+)",
    "Registration:": r"(?P<registration>[^,]+), Completed: (?P<completed>\S+)",
    "Events:": (
        r"Critical \((?P<critical_events>\d+)\)/Non-critical "
        r"\((?P<non_critical_events>\d+)\)"
    ),
    "Last Received:": r"(?P<last_received>\S+) \((?P<last_received_type>.+)\)",
    "Last gw update:": r"(?P<last_gateway_update>.+)",
    "Reference Count:": r"(?P<reference_count>\d+)",
    "Interface Handle:": r"(?P<interface_handle>\S+)",
    "Attr ref-count:": r"(?P<attribute_reference_count>\d+)",
}


_DETAILS = {
    "Tree Nexthop Handle": r"(?P<tree_nexthop_handle>\S+)",
    "Nexthop sync slot": r"(?P<n_nexthop_sync_slot>\S+)",
    "ORR afi bits": r"(?P<orr_afi_bits>\S+)",
    "Linked Nexthop Count": r"(?P<n_linked_nexthop_count>\S+)",
}
_LISTS = {"Status", "Active Tables", "Metrices", "Reference Counts", "Encapsulations"}


def _detail(hop: Nexthop, label: str, value: str, line: str) -> None:
    value = value.strip()
    if label == "Encapsulations":
        if placeholder(value):
            return
        if not re.fullmatch(r"(?:\[[^]]*\]\s*)+", value):
            raise ValueError(line)
        hop.setdefault("encapsulations", []).extend(re.findall(r"\[([^]]+)\]", value))
    elif not fields(hop, value, (_DETAILS[label],)):
        raise ValueError(line)


def _field(hop: Nexthop, line: str) -> None:
    label, _, value = line.partition(":")
    if label == "Nexthop Flags":
        if value.strip().lower() not in {"", "none", "n/a", "-"}:
            hop["flags"] = (hop.get("flags", "") + " " + value.strip()).strip()
    elif label in _DETAILS or label == "Encapsulations":
        _detail(hop, label, value, line)
    elif label in _LISTS and value.strip():
        values = re.findall(r"\[([^]]+)\]", value)
        if not values:
            raise ValueError(line)
        if label == "Status":
            hop.setdefault("status", []).extend(values)
        elif label == "Active Tables":
            hop.setdefault("active_tables", []).extend(values)
        elif label == "Metrices":
            hop.setdefault("metrics", []).extend(values)
        else:
            hop.setdefault("reference_counts", []).extend(int(n) for n in values)
    else:
        read_fields(
            hop,
            line,
            _FIELDS,
            {
                "paths",
                "prefix_length",
                "metric",
                "critical_events",
                "non_critical_events",
                "reference_count",
                "attribute_reference_count",
            },
        )


@register(
    OS.CISCO_IOSXR,
    r"show bgp ipv6 unicast nexthops (?P<ip_address>[\da-f]*:[\da-f.:]+)",
    doc_template="show bgp ipv6 unicast nexthops <ip-address>",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp(?: vrf (?P<vrf>\S+))? nexthops (?P<ip_address>[\da-f.:]+)",
    doc_template="show bgp [vrf <vrf>] nexthops <ip-address>",
)
class ShowBgpNexthopsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show bgp [vrf <vrf>] nexthops <ip-address>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BGP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(vrfs={})
        for block in re.split(r"(?m)^[ \t]*Nexthop: ", output)[1:]:
            address, *lines = map(str.strip, block.splitlines())
            vrf = next(
                (line[5:].strip() for line in lines if line.startswith("VRF: ")), None
            )
            if not vrf:
                raise ValueError("Missing VRF for BGP next hop")
            hop: Nexthop = {}
            label = ""
            for line in lines:
                if label in _LISTS and re.fullmatch(r"(?:\[[^]]+\]\s*)+", line):
                    line = f"{label}: {line}"
                label = line.partition(":")[0]
                _field(hop, line)
            if not address or not hop or address in result["vrfs"].get(vrf, {}):
                raise ValueError("Missing next hop data")
            result["vrfs"].setdefault(vrf, {})[address] = hop
        if not result["vrfs"]:
            raise ValueError("Missing next hop")
        return result
