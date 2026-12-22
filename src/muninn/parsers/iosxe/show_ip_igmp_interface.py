"""Parse IOS-XE show ip igmp interface."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_interface import (
        ShowIpIgmpInterfaceResultWithNulls,
    )

GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]


class StateLimit(TypedDict):
    """Active and maximum IGMP states."""

    active: int
    maximum: int


class Interface(TypedDict):
    """Interface state and IGMP parameters."""

    status: NotRequired[str]
    line_protocol: NotRequired[str]
    internet_protocol_processing: NotRequired[str]
    internet_address: NotRequired[str]
    igmp: NotRequired[str]
    vrf: NotRequired[str]
    host_version: NotRequired[int]
    router_version: NotRequired[int]
    query_interval_seconds: NotRequired[int]
    configured_query_interval_seconds: NotRequired[int]
    robustness_variable: NotRequired[int]
    querier_timeout_seconds: NotRequired[int]
    configured_querier_timeout_seconds: NotRequired[int]
    max_query_response_time_seconds: NotRequired[int]
    last_member_query_count: NotRequired[int]
    last_member_query_response_interval_ms: NotRequired[int]
    inbound_access_group: NotRequired[str]
    joins: NotRequired[int]
    leaves: NotRequired[int]
    state_limit: NotRequired[StateLimit]
    multicast_routing: NotRequired[str]
    ttl_threshold: NotRequired[int]
    designated_router: NotRequired[str]
    designated_router_local: NotRequired[bool]
    querying_router: NotRequired[str]
    querying_router_local: NotRequired[bool]
    joined_groups: NotRequired[dict[GroupAddress, int]]


class ShowIpIgmpInterfaceResult(TypedDict):
    """Interface details and global limits."""

    global_state_limit: NotRequired[StateLimit]
    interfaces: dict[InterfaceName, Interface]


def _limit(line: str) -> StateLimit:
    match = re.fullmatch(
        r"(?:Global|Interface) IGMP State Limit : (\d+) active out of (\d+) max", line
    )
    if not match:
        raise ValueError(f"Invalid IGMP state limit: {line}")
    return StateLimit(active=int(match[1]), maximum=int(match[2]))


def _duration(value: str, unit: str) -> int:
    amount, printed_unit = value.split()
    if printed_unit != unit:
        raise ValueError(f"Expected {unit} in IGMP timer: {value}")
    return int(amount)


def _timers(entry: Interface, key: str, value: str) -> None:
    match key:
        case "IGMP query interval":
            entry["query_interval_seconds"] = _duration(value, "seconds")
        case "IGMP configured query interval":
            entry["configured_query_interval_seconds"] = _duration(value, "seconds")
        case "IGMP querier timeout":
            entry["querier_timeout_seconds"] = _duration(value, "seconds")
        case "IGMP configured querier timeout":
            entry["configured_querier_timeout_seconds"] = _duration(value, "seconds")
        case "IGMP max query response time":
            entry["max_query_response_time_seconds"] = _duration(value, "seconds")
        case "Last member query count":
            entry["last_member_query_count"] = int(value)
        case "Last member query response interval":
            entry["last_member_query_response_interval_ms"] = _duration(value, "ms")


def _parameter(entry: Interface, line: str) -> None:
    key, separator, value = line.partition(" is ")
    if not separator or missing(value):
        return
    match key:
        case "IGMP robustness-variable":
            entry["robustness_variable"] = int(value)
        case "Internet address":
            entry["internet_address"] = value
        case "IGMP":
            entry["igmp"] = value.removesuffix(" on interface")
        case "Current IGMP host version":
            entry["host_version"] = int(value)
        case "Current IGMP router version":
            entry["router_version"] = int(value)
        case "Inbound IGMP access group":
            entry["inbound_access_group"] = value
        case "Multicast routing":
            entry["multicast_routing"] = value.removesuffix(" on interface")
        case "Multicast TTL threshold":
            entry["ttl_threshold"] = int(value)
        case _:
            _timers(entry, key, value)


def _router(entry: Interface, line: str) -> None:
    match = re.fullmatch(
        r"(Multicast designated router \(DR\)|IGMP querying router) is "
        rf"({IPV4_ADDRESS})( \(this system\))?",
        line,
    )
    if not match:
        raise ValueError(f"Invalid IGMP router: {line}")
    if match[1] == "IGMP querying router":
        entry.update(querying_router=match[2], querying_router_local=bool(match[3]))
    else:
        entry.update(designated_router=match[2], designated_router_local=bool(match[3]))


def _details(entry: Interface, line: str) -> None:
    if line.startswith("Internet protocol processing "):
        status = line.removeprefix("Internet protocol processing ")
        if not missing(status):
            entry["internet_protocol_processing"] = status
    elif line.startswith("Multicast Routing table "):
        entry["vrf"] = line.split()[-1]
    elif line.startswith("Interface IGMP State Limit"):
        entry["state_limit"] = _limit(line)
    elif line.startswith("IGMP activity:"):
        match = re.fullmatch(r"IGMP activity: (\d+) joins, (\d+) leaves", line)
        if not match:
            raise ValueError(f"Invalid IGMP activity: {line}")
        entry.update(joins=int(match[1]), leaves=int(match[2]))
    elif line.startswith(
        ("Multicast designated router (DR) is", "IGMP querying router is")
    ):
        _router(entry, line)
    elif line == "No multicast groups joined by this system":
        entry["joined_groups"] = {}
    elif re.match(rf"{IPV4_ADDRESS}(?:\(|\s|$)", line):
        _memberships(entry, line)
    else:
        _parameter(entry, line)


def _memberships(entry: Interface, line: str) -> None:
    for token in line.split():
        match = re.fullmatch(rf"({IPV4_ADDRESS})\((\d+)\)", token)
        if not match:
            raise ValueError(f"Invalid joined group: {token}")
        entry.setdefault("joined_groups", {})[match[1]] = int(match[2])


@register(OS.CISCO_IOSXE, "show ip igmp interface")
@register(OS.CISCO_IOSXE, rf"show ip igmp interface (?P<interface>{INTERFACE_NAME})")
@register(OS.CISCO_IOSXE, r"show ip igmp vrf (?P<vrf>\S+) interface")
class ShowIpIgmpInterfaceParser(
    BaseParser[ShowIpIgmpInterfaceResult, "ShowIpIgmpInterfaceResultWithNulls"]
):
    """Parse show ip igmp interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpInterfaceResult:
        """Extract show ip igmp interface data."""
        result = ShowIpIgmpInterfaceResult(interfaces={})
        current = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Global IGMP State Limit"):
                result["global_state_limit"] = _limit(line)
            elif re.match(r"\S+ is .*?, line protocol", line):
                match = re.fullmatch(
                    rf"({INTERFACE_NAME}) is ([^,]+), line protocol is ([^,]+)", line
                )
                if not match:
                    raise ValueError(f"Invalid interface status: {line}")
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
                current = Interface()
                if not missing(match[2]):
                    current["status"] = match[2]
                if not missing(match[3]):
                    current["line_protocol"] = match[3]
                result["interfaces"][name] = current
            elif current is not None:
                _details(current, line)
        if not result["interfaces"]:
            raise ValueError("No IGMP interfaces found")
        return result
