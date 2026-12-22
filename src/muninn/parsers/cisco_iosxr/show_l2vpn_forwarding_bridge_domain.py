"""IOS-XR forwarding-plane bridge membership and operational settings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_forwarding_bridge_domain import (
        ShowL2vpnForwardingBridgeDomainResultWithNulls,
    )

Evi = Annotated[str, SchemaDoc("EVPN instance number.")]
BridgeDomain = Annotated[
    str, SchemaDoc("Bridge group and bridge domain names separated by a colon.")
]


class Peer(TypedDict):
    """Configured pseudowires from one neighbor in this bridge."""

    pw_ids: list[str]


class Domain(TypedDict):
    """Forwarding state excluding MAC populations and internal object data."""

    state: str
    software_mac_learning: NotRequired[str]
    igmp_flooding: NotRequired[str]
    mld_flooding: NotRequired[str]
    stp_participating: NotRequired[str]
    routed_interface: NotRequired[str]
    routed_interface_state: NotRequired[str]
    arp_suppression: NotRequired[str]
    nd_suppression: NotRequired[str]
    acs: NotRequired[dict[InterfaceName, str]]
    evpns: NotRequired[dict[Evi, str]]
    pseudowires: NotRequired[dict[NeighborAddress, Peer]]


class ShowL2vpnForwardingBridgeDomainResult(TypedDict):
    """Forwarding domains indexed by group:name."""

    bridge_domains: dict[BridgeDomain, Domain]


_HEADER = re.compile(r"Bridge-domain name: (\S+), id: \d+, state: (.+)")
_ROUTED = re.compile(r"Routed interface: (\S+), Xconnect id: \S+, state: ([^,]+)")
_SUPPRESSION = re.compile(r"ARP Suppression: (\S+), ND Suppression: (\S+)")
_SNOOP = re.compile(r"(IGMP|MLD) snooping: \S+, flooding: (\S+)")
_PORT = re.compile(r"(\S+), state: (.+)")
_WIRE = re.compile(r"Nbor (\S+) pw-id (\d+)")


def _settings(domain: Domain, line: str) -> None:
    if line.startswith("Software MAC learning: "):
        domain["software_mac_learning"] = line.split(": ")[1]
    elif line.startswith("STP participating: "):
        domain["stp_participating"] = line.split(": ")[1]
    elif m := _SNOOP.match(line):
        if m[1] == "IGMP":
            domain["igmp_flooding"] = m[2]
        else:
            domain["mld_flooding"] = m[2]
    elif m := _ROUTED.match(line):
        domain["routed_interface"] = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
        domain["routed_interface_state"] = m[2]
    elif m := _SUPPRESSION.match(line):
        domain.update(arp_suppression=m[1], nd_suppression=m[2])


def _parse_block(lines: list[str], state: str) -> Domain:
    domain: Domain = {"state": state}
    evpn_state = ""
    for raw in lines:
        line = raw.strip()
        if line == "Object: BRIDGE":
            break
        if m := _PORT.fullmatch(line):
            if m[1] == "EVPN":
                evpn_state = m[2].lower()
            else:
                name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
                domain.setdefault("acs", {})[name] = m[2]
        elif evpn_state and line.startswith("Evi: "):
            domain.setdefault("evpns", {})[line.split()[1]] = evpn_state
            evpn_state = ""
        elif m := _WIRE.match(line):
            peer = domain.setdefault("pseudowires", {}).setdefault(m[1], {"pw_ids": []})
            peer["pw_ids"].append(m[2])
        else:
            _settings(domain, line)
    return domain


@register(
    OS.CISCO_IOSXR,
    r"show l2vpn forwarding bridge-domain (?P<bd>\S+) private "
    r"no-statistics location (?P<location>\S+)",
)
class ShowL2vpnForwardingBridgeDomainParser(
    BaseParser[
        ShowL2vpnForwardingBridgeDomainResult,
        "ShowL2vpnForwardingBridgeDomainResultWithNulls",
    ]
):
    """Read the named forwarding bridge at one location."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnForwardingBridgeDomainResult:
        """Keep the qualified name printed by the device."""
        lines = output.splitlines()
        for index, line in enumerate(lines):
            if m := _HEADER.match(line.strip()):
                return {
                    "bridge_domains": {m[1]: _parse_block(lines[index + 1 :], m[2])}
                }
        msg = "No forwarding bridge domain found"
        raise ValueError(msg)
