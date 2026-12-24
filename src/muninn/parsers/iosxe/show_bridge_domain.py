"""Parse IOS-XE bridge domains and their forwarding tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_NAME,
    IPV4_ADDRESS,
    MAC_ADDRESS,
    SEPARATOR_DASH_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bridge_domain import ShowBridgeDomainResultWithNulls

DomainId = Annotated[str, SchemaDoc("Bridge domain ID.")]
GroupId = Annotated[str, SchemaDoc("Split-horizon group number.")]
VfiName = Annotated[str, SchemaDoc("Virtual forwarding instance name.")]
MacAddress = Annotated[str, SchemaDoc("MAC address in dotted notation.")]


class MacEntry(TypedDict):
    """Forwarding policy and pseudoport for a MAC address."""

    aed: NotRequired[int]
    policy: str
    tag: str
    age: int
    pseudoport: str


class SplitHorizonGroup(TypedDict):
    """Port count and service instances in a split-horizon group."""

    ports: int
    service_instances: dict[InterfaceName, list[int]]


class BridgeDomainInterface(TypedDict):
    """State of the bridge domain's own interface."""

    state: str


class BridgeDomain(TypedDict):
    """State, member ports, and MAC table."""

    ports: int
    state: str
    mac_learning: NotRequired[str]
    aging_timer_seconds: NotRequired[int]
    unknown_unicast_flooding_suppression: NotRequired[str]
    maximum_address_limit: NotRequired[int]
    bridge_domain_interfaces: NotRequired[dict[InterfaceName, BridgeDomainInterface]]
    service_instances: NotRequired[dict[InterfaceName, list[int]]]
    split_horizon_groups: NotRequired[dict[GroupId, SplitHorizonGroup]]
    evpn_instances: NotRequired[list[int]]
    vfis: NotRequired[dict[VfiName, dict[NeighborAddress, list[int]]]]
    mac_addresses: NotRequired[dict[MacAddress, MacEntry]]


class ShowBridgeDomainResult(TypedDict):
    """Bridge domains by ID."""

    bridge_domains: dict[DomainId, BridgeDomain]


_HEADER = re.compile(
    r"Bridge-domain (\d+) \((\d+) ports in all\)\n"
    r"State: (.+?)(?: Mac learning: (.+))?(?:\n|$)"
    r"(?:Aging-Timer: (\d+) second\(s\)(?:\n|$))?"
    r"(?:Unknown Unicast Flooding Suppression: (.+)(?:\n|$))?"
    r"(?:Maximum address limit: (\d+)(?:\n|$))?"
)
_SERVICE = re.compile(
    rf"({INTERFACE_NAME}) service instance (\d+)( \(split-horizon\))?"
)
_BDI = re.compile(r"(?m)^(BDI\d+) \((.+)\)$")
_MAC = re.compile(rf"(\d+|-) ({MAC_ADDRESS}) (\S+) (\S+) (\d+) (\S+)")


def _mac_table(rows: str) -> dict[str, MacEntry]:
    entries: dict[str, MacEntry] = {}
    for line in rows.strip().splitlines():
        if SEPARATOR_DASH_RE.fullmatch(line):
            continue
        match = _MAC.fullmatch(line)
        if not match or match[2] in entries:
            raise ValueError(f"Invalid or duplicate MAC entry: {line}")
        aed, address, policy, tag, age, port = match.groups()
        if ".EFP" in port:
            port = canonical_interface_name(port, os=OS.CISCO_IOSXE)
        entry = MacEntry(policy=policy, tag=tag, age=int(age), pseudoport=port)
        if aed != "-":
            entry["aed"] = int(aed)
        entries[address] = entry
    return entries


def _own_interfaces(domain: BridgeDomain, members: str) -> str:
    """Read the BDI lines and return the other member lines."""
    if interfaces := _BDI.findall(members):
        domain["bridge_domain_interfaces"] = {
            name: BridgeDomainInterface(state=state) for name, state in interfaces
        }
    return _BDI.sub("", members)


def _members(domain: BridgeDomain, members: str) -> None:
    group = None
    for line in members.split("\n"):
        if not line:
            continue
        if match := re.fullmatch(
            r"(\d+) ports belonging to split-horizon group (\d+)", line
        ):
            groups = domain.setdefault("split_horizon_groups", {})
            if match[2] in groups:
                raise ValueError(f"Duplicate split-horizon group: {line}")
            group = groups[match[2]] = SplitHorizonGroup(
                ports=int(match[1]), service_instances={}
            )
            continue
        if match := _SERVICE.fullmatch(line):
            if match[3] and group is None:
                raise ValueError(f"Missing split-horizon group: {line}")
            services = (
                group["service_instances"]
                if match[3] and group
                else domain.setdefault("service_instances", {})
            )
            values = services.setdefault(
                canonical_interface_name(match[1], os=OS.CISCO_IOSXE), []
            )
            value = int(match[2])
        elif match := re.fullmatch(r"EVPN Instance (\d+)", line):
            values = domain.setdefault("evpn_instances", [])
            value = int(match[1])
        elif match := re.fullmatch(rf"vfi (\S+) neighbor ({IPV4_ADDRESS}) (\d+)", line):
            values = (
                domain.setdefault("vfis", {})
                .setdefault(match[1], {})
                .setdefault(match[2], [])
            )
            value = int(match[3])
        else:
            raise ValueError(f"Invalid bridge member: {line}")
        if value in values:
            raise ValueError(f"Duplicate bridge member: {line}")
        values.append(value)


@register(OS.CISCO_IOSXE, "show bridge-domain")
@register(OS.CISCO_IOSXE, r"show bridge-domain (?P<id>\d+)")
class ShowBridgeDomainParser(
    BaseParser[ShowBridgeDomainResult, "ShowBridgeDomainResultWithNulls"]
):
    """Parse show bridge-domain."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBridgeDomainResult:
        """Read each domain following the optional load and clock banner."""
        domains: dict[str, BridgeDomain] = {}
        text = "\n".join(
            " ".join(line.split()) for line in output.splitlines() if line.strip()
        )
        for block in re.split(r"(?m)^(?=Bridge-domain )", text)[1:]:
            match = _HEADER.match(block)
            if not match or match[1] in domains:
                raise ValueError(f"Invalid or duplicate bridge domain: {block}")
            identifier, count, state, learning, timer, flooding, limit = match.groups()
            members, marker, rows = block[match.end() :].partition(
                "AED MAC address Policy Tag Age Pseudoport"
            )
            domain = BridgeDomain(
                ports=int(count),
                state=state,
            )
            if learning:
                domain["mac_learning"] = learning
            if timer:
                domain["aging_timer_seconds"] = int(timer)
            if flooding:
                domain["unknown_unicast_flooding_suppression"] = flooding
            if limit:
                domain["maximum_address_limit"] = int(limit)
            if marker:
                domain["mac_addresses"] = _mac_table(rows)
            _members(domain, _own_interfaces(domain, members))
            domains[identifier] = domain
        if not domains:
            raise ValueError("No bridge domains found")
        return {"bridge_domains": domains}
