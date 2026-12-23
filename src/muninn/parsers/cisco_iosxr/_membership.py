"""IGMP and MLD interface details."""

import re
from typing import NotRequired, TypedDict, cast

from muninn.schema import InterfaceName

from ._multicast import XR_INTERFACE, blocks, interface, present


class MembershipInterface(TypedDict):
    """Interface status and query activity."""

    status: str
    line_protocol: str
    address: NotRequired[str]
    protocol_status: NotRequired[str]
    multihoming_status: NotRequired[str]
    multihoming_stale: NotRequired[bool]
    location: NotRequired[str]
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


_NUMBERS = {
    "Current {} version": "version",
    "{} query interval": "query_interval_seconds",
    "{} querier timeout": "querier_timeout_seconds",
    "{} max query response time": "max_query_response_time_seconds",
    "Last member query response interval": (
        "last_member_query_response_interval_seconds"
    ),
}
_ELAPSED = {
    "Time elapsed since last query sent": "since_last_query_sent",
    "Time elapsed since IGMP router enabled": "since_router_enabled",
    "Time elapsed since last report received": "since_last_report_received",
}


def _activity(entry: MembershipInterface, value: str) -> None:
    match = re.fullmatch(r"(\d+) joins, (\d+) leaves", value)
    if not match:
        raise ValueError(f"Invalid membership activity: {value}")
    entry["joins"], entry["leaves"] = int(match[1]), int(match[2])


def _multihoming(entry: MembershipInterface, value: str) -> None:
    match = re.fullmatch(r"(\S+) on interface(?: \[Stale : (True|False)\])?", value)
    if not match:
        raise ValueError(f"Invalid multihoming status: {value}")
    entry["multihoming_status"] = match[1]
    if match[2]:
        entry["multihoming_stale"] = match[2] == "True"


def _setting(entry: MembershipInterface, label: str, value: str, protocol: str) -> None:
    if label == "Internet address":
        entry["address"] = value
    # XR 7.11 prints IGMP_AFD for both protocols.
    elif label in {protocol, "IGMP_AFD"}:
        entry["protocol_status"] = value.removesuffix(" on interface")
    elif label == "Multihoming":
        _multihoming(entry, value)
    elif label == "Location":
        entry["location"] = value
    else:
        entry["querying_router"] = value.removesuffix(" (this system)")
        entry["is_local_querier"] = value.endswith(" (this system)")


def _detail(entry: MembershipInterface, line: str, protocol: str) -> None:
    """Read one line, rejecting labels this parser doesn't know."""
    fields = cast(dict[str, object], entry)
    for label, name in _ELAPSED.items():
        if line.startswith(label):
            if present(value := line.removeprefix(label).strip()):
                fields[name] = value
            return
    if line.startswith(f"{protocol} activity:"):
        value = line.partition(":")[2].strip()
        if present(value):
            _activity(entry, value)
        return
    label, _, value = line.partition(" is ")
    value = value.strip()
    numbers = {key.format(protocol): name for key, name in _NUMBERS.items()}
    if label in numbers:
        if present(value):
            fields[numbers[label]] = int(value.removesuffix(" seconds"))
    elif label in {
        "Internet address",
        protocol,
        "IGMP_AFD",
        "Multihoming",
        "Location",
        f"{protocol} querying router",
    }:
        if present(value):
            _setting(entry, label, value, protocol)
    else:
        raise ValueError(f"Unrecognized {protocol} interface line: {line}")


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
            # A capture can end with the device prompt.
            if not re.match(r"\S+[#>]", line):
                _detail(entry, line, protocol)
        interfaces[name] = entry
    return {"interfaces": interfaces}
