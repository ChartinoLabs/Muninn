"""Parse IOS-XR `show ipv6 interface`."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ipv6_interface import (
        ShowIpv6InterfaceResultWithNulls,
    )

GlobalAddress = Annotated[
    str, SchemaDoc("Global IPv6 address assigned to the interface.")
]
CounterName = Annotated[str, SchemaDoc("Counter name.")]


class Address(TypedDict):
    """Global unicast address attributes."""

    subnet: str
    flags: NotRequired[list[str]]
    route_tag: NotRequired[int]


class Interface(TypedDict):
    """IPv6 interface state and configuration."""

    state: str
    protocol: str
    vrf_id: str
    ipv6_status: NotRequired[str]
    link_local: NotRequired[str]
    link_local_flags: NotRequired[list[str]]
    global_unicast: NotRequired[dict[GlobalAddress, Address]]
    joined_groups: NotRequired[list[str]]
    mtu: NotRequired[int]
    ipv6_mtu: NotRequired[int]
    icmp_redirects: NotRequired[str]
    icmp_unreachables: NotRequired[str]
    dad: NotRequired[str]
    dad_attempts: NotRequired[int]
    reachable_time_ms: NotRequired[int]
    cache_entry_limit: NotRequired[int]
    advertised_retransmit_interval_ms: NotRequired[int]
    advertisement_interval_seconds: NotRequired[int]
    advertisement_min_seconds: NotRequired[int]
    advertisement_max_seconds: NotRequired[int]
    advertisement_lifetime_seconds: NotRequired[int]
    host_address_configuration: NotRequired[str]
    outgoing_acl: NotRequired[str]
    inbound_common_acl: NotRequired[str]
    inbound_acl: NotRequired[str]
    table_id: NotRequired[str]
    counters: NotRequired[dict[CounterName, int]]


class ShowIpv6InterfaceResult(TypedDict):
    """IPv6 interfaces by VRF."""

    vrfs: dict[VrfName, dict[InterfaceName, Interface]]


_HEADER = re.compile(
    r"(\S+) is ([^,]+), ipv6 protocol is ([^,]+), Vrfid is (.+) \((\S+)\)"
)
_COUNTERS = {
    "Complete protocol adjacency",
    "Complete glean adjacency",
    "Incomplete protocol adjacency",
    "Incomplete glean adjacency",
    "Dropped protocol request",
    "Dropped glean request",
    "RA DNS Server Address Count",
    "RA DNS Search list Count",
}


def _link_local(line: str, entry: Interface) -> None:
    if line.startswith("IPv6 is "):
        status, sep, local = line.removeprefix("IPv6 is ").partition(
            ", link-local address "
        )
        if status:
            entry["ipv6_status"] = status
        if not sep:
            return
        if local == "is":
            raise ValueError(f"Invalid IPv6 link-local address: {line}")
        if local.startswith("is "):
            entry["link_local"] = local.removeprefix("is ").split()[0]
            if flags := re.findall(r"\[([^]]+)\]", local):
                entry["link_local_flags"] = flags


def _unicast(line: str, entry: Interface) -> None:
    if line == "No global unicast address is configured":
        entry["global_unicast"] = {}
    elif ", subnet is " in line:
        address, details = line.split(", subnet is ")
        subnet = details.split()[0]
        info = Address(subnet=subnet)
        if flags := re.findall(r"\[([^]]+)\]", details):
            info["flags"] = flags
        if tag := re.search(r"\broute-tag\s+(\d+)\b", details):
            info["route_tag"] = int(tag[1])
        addresses = entry.setdefault("global_unicast", {})
        if address in addresses:
            raise ValueError(f"Duplicate global unicast address: {address}")
        addresses[address] = info
    elif re.match(r"^[\da-fA-F:]+, subnet\b", line):
        raise ValueError(f"Invalid unicast subnet: {line}")
    elif line.startswith("Joined group address(es):"):
        entry.setdefault("joined_groups", []).extend(line.partition(":")[2].split())
    elif "joined_groups" in entry and re.fullmatch(
        r"(?i)ff[\da-f:]+(?:\s+ff[\da-f:]+)*", line
    ):
        entry["joined_groups"].extend(line.split())


def _discovery(line: str, entry: Interface) -> None:
    if match := re.fullmatch(r"ND DAD is ([^,]+), number of DAD attempts (\d+)", line):
        entry["dad"] = match[1]
        entry["dad_attempts"] = int(match[2])
    elif line.startswith("ND DAD is "):
        entry["dad"] = line.removeprefix("ND DAD is ")
    elif match := re.fullmatch(r"ND reachable time is (\d+) milliseconds", line):
        entry["reachable_time_ms"] = int(match[1])
    elif match := re.fullmatch(r"ND cache entry limit is (\d+)", line):
        entry["cache_entry_limit"] = int(match[1])
    elif match := re.fullmatch(
        r"ND advertised retransmit interval is (\d+) milliseconds", line
    ):
        entry["advertised_retransmit_interval_ms"] = int(match[1])
    elif match := re.fullmatch(
        r"ND router advertisements are sent every (\d+)(?: to (\d+))? seconds", line
    ):
        if match[2]:
            entry["advertisement_min_seconds"] = int(match[1])
            entry["advertisement_max_seconds"] = int(match[2])
        else:
            entry["advertisement_interval_seconds"] = int(match[1])
    elif match := re.fullmatch(
        r"ND router advertisements live for (\d+) seconds", line
    ):
        entry["advertisement_lifetime_seconds"] = int(match[1])


def _properties(line: str, entry: Interface) -> None:
    label, _, value = line.partition(":")
    if label in _COUNTERS and value.strip():
        entry.setdefault("counters", {})[label.lower().replace(" ", "_")] = int(value)
    elif match := re.fullmatch(r"MTU is (\d+) \((\d+) is available to IPv6\)", line):
        entry["mtu"] = int(match[1])
        entry["ipv6_mtu"] = int(match[2])
    elif line.startswith("MTU is "):
        raise ValueError(f"Invalid IPv6 MTU: {line}")
    elif line.startswith("ICMP redirects are "):
        entry["icmp_redirects"] = line.removeprefix("ICMP redirects are ")
    elif line.startswith("ICMP unreachables are "):
        entry["icmp_unreachables"] = line.removeprefix("ICMP unreachables are ")
    elif line.startswith("Hosts use "):
        entry["host_address_configuration"] = line.removeprefix(
            "Hosts use "
        ).removesuffix(" for addresses.")
    else:
        _access_lists(line, entry)


def _access_lists(line: str, entry: Interface) -> None:
    if line.startswith("Outgoing access list is "):
        entry["outgoing_acl"] = line.removeprefix("Outgoing access list is ")
    elif match := re.fullmatch(
        r"Inbound\s+(?:common access list is ([^,]+), )?access list is (.+)", line
    ):
        if match[1]:
            entry["inbound_common_acl"] = match[1]
        entry["inbound_acl"] = match[2]
    elif line.startswith("Table Id is "):
        entry["table_id"] = line.split()[-1]


def _lines(output: str) -> Iterator[str]:
    """Join only address attributes with their preceding address."""
    pending = ""
    for raw in output.splitlines():
        line = raw.strip()
        if pending and line.startswith(("[", "with route-tag ", "subnet is ")):
            pending += " " + line
            continue
        if pending:
            yield pending
            pending = ""
        if (
            line.startswith("IPv6 is ")
            or ", subnet is " in line
            or re.fullmatch(r"[a-fA-F\d:]+,", line)
        ):
            pending = line
        else:
            yield line
    if pending:
        yield pending


@register(
    OS.CISCO_IOSXR,
    r"show ipv6(?: vrf (?P<vrf>\S+))? interface(?: (?P<interface>[a-zA-Z-]+ ?\d\S*))?",
    doc_template="show ipv6 [vrf <vrf>] interface [<interface>]",
)
class ShowIpv6InterfaceParser(
    BaseParser[ShowIpv6InterfaceResult, "ShowIpv6InterfaceResultWithNulls"]
):
    """Parse show ipv6 interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6InterfaceResult:
        """Extract ipv6 interface data."""
        vrfs: dict[str, dict[str, Interface]] = {}
        entry: Interface | None = None
        for line in _lines(output):
            if match := _HEADER.fullmatch(line):
                name, state, protocol, vrf, vrf_id = match.groups()
                entry = Interface(state=state, protocol=protocol, vrf_id=vrf_id)
                interfaces = vrfs.setdefault(vrf, {})
                name = canonical_interface_name(name, os=OS.CISCO_IOSXR)
                if name in interfaces:
                    raise ValueError(f"Duplicate IPv6 interface: {name}")
                interfaces[name] = entry
            elif re.match(r"^\S+ is [^,]+, .*protocol\b", line, re.I):
                entry = None
            elif entry is not None:
                _link_local(line, entry)
                _unicast(line, entry)
                _discovery(line, entry)
                _properties(line, entry)
        if not vrfs:
            raise ValueError("Missing IPv6 interfaces")
        return {"vrfs": vrfs}
