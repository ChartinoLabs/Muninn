"""IGMP and MLD interface details."""

import re
from typing import NotRequired, TypedDict

from muninn.schema import InterfaceName

from ._multicast import XR_INTERFACE, blocks, interface, present


class MembershipInterface(TypedDict):
    """Interface status and query activity."""

    status: str
    line_protocol: str
    address: NotRequired[str]
    protocol_status: NotRequired[str]
    version: NotRequired[int]
    query_interval_seconds: NotRequired[int]
    querier_timeout_seconds: NotRequired[int]
    max_query_response_time_seconds: NotRequired[int]
    last_member_query_response_interval_seconds: NotRequired[int]
    joins: NotRequired[int]
    leaves: NotRequired[int]
    querying_router: NotRequired[str]
    is_local_querier: NotRequired[bool]
    since_last_query_sent: NotRequired[str]
    since_router_enabled: NotRequired[str]
    since_last_report_received: NotRequired[str]


class MembershipResult(TypedDict):
    """Membership details by interface."""

    interfaces: dict[InterfaceName, MembershipInterface]


def _details(entry: MembershipInterface, line: str, protocol: str) -> None:
    if line.startswith(protocol + " activity:"):
        activity = re.fullmatch(r"\w+ activity:\s+(\d+) joins, (\d+) leaves", line)
        if not present(line.partition(":")[2]):
            return
        if not activity:
            raise ValueError(line)
        entry["joins"], entry["leaves"] = int(activity[1]), int(activity[2])
    elif line.startswith("Time elapsed since "):
        label, _, elapsed = line.rpartition(" ")
        if not present(elapsed):
            return
        if label == "Time elapsed since last query sent":
            entry["since_last_query_sent"] = elapsed
        elif label == "Time elapsed since IGMP router enabled":
            entry["since_router_enabled"] = elapsed
        elif label == "Time elapsed since last report received":
            entry["since_last_report_received"] = elapsed


def _setting(entry: MembershipInterface, label: str, value: str, protocol: str) -> None:
    if label == "Internet address":
        entry["address"] = value
    elif label == protocol:
        entry["protocol_status"] = value.removesuffix(" on interface")
    elif label == f"Current {protocol} version":
        entry["version"] = int(value)
    elif label == f"{protocol} query interval":
        entry["query_interval_seconds"] = int(value.removesuffix(" seconds"))
    elif label == f"{protocol} querier timeout":
        entry["querier_timeout_seconds"] = int(value.removesuffix(" seconds"))
    elif label == f"{protocol} max query response time":
        entry["max_query_response_time_seconds"] = int(value.removesuffix(" seconds"))
    elif label == "Last member query response interval":
        entry["last_member_query_response_interval_seconds"] = int(
            value.removesuffix(" seconds")
        )
    elif label == f"{protocol} querying router":
        entry["querying_router"] = value.removesuffix(" (this system)")
        entry["is_local_querier"] = value.endswith(" (this system)")


def membership(output: str, protocol: str) -> MembershipResult:
    """Read enabled and disabled interface blocks."""
    interfaces: dict[str, MembershipInterface] = {}
    header = r"(\S+) is (.+), line protocol is (.+)"
    for match, lines in blocks(
        output, header, rf"(?:{XR_INTERFACE} is\b|\S+ is .+, line protocol is )"
    ):
        name = interface(match[1])
        if name in interfaces:
            raise ValueError(f"Repeated interface {name}")
        entry: MembershipInterface = {"status": match[2], "line_protocol": match[3]}
        for line in lines:
            label, sep, value = line.partition(" is ")
            if sep and present(value):
                _setting(entry, label.strip(), value.strip(), protocol)
            else:
                _details(entry, line, protocol)
        interfaces[name] = entry
    return {"interfaces": interfaces}
