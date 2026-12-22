"""IOS-XR bridge-domain overview, including ACs and primary and backup PWs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr import show_l2vpn_bridge_domain_detail as detail
from muninn.parsers.cisco_iosxr.show_l2vpn_bridge_domain_detail import (
    BridgeDomain,
    VfiName,
)
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_bridge_domain import (
        ShowL2vpnBridgeDomainResultWithNulls,
    )

WireId = Annotated[str, SchemaDoc("Pseudowire ID.")]


class Wire(TypedDict):
    """Pseudowire identified by peer and configured PW ID."""

    state: str
    backup: bool


class Vfi(TypedDict):
    """Named VFI and its peers."""

    state: str
    pseudowires: NotRequired[dict[NeighborAddress, dict[WireId, Wire]]]


class Domain(TypedDict):
    """A domain in a bridge group."""

    state: str
    mac_aging_time_seconds: NotRequired[int]
    mac_limit: NotRequired[int]
    mac_limit_action: NotRequired[str]
    mac_limit_notification: NotRequired[str]
    evpn_states: NotRequired[list[str]]
    acs: NotRequired[dict[InterfaceName, str]]
    access_pws: NotRequired[dict[NeighborAddress, dict[WireId, Wire]]]
    vfis: NotRequired[dict[VfiName, Vfi]]


class ShowL2vpnBridgeDomainResult(TypedDict):
    """Qualified service identities and bare names accepted by bd-name."""

    bridge_domains: dict[BridgeDomain, Domain]
    bridge_domain_names: list[str]


_POLICY = re.compile(
    r"Aging: (\d+) s, MAC limit: (\d+), Action: (.+?), Notification: (.+)"
)
_AC = re.compile(r"(\S+), state: ([^,]+), (?:Static|BVI) MAC addresses:")
_PW = re.compile(
    r"Neighbor (\S+) pw-id (\d+), state: ([^,]+), Static MAC addresses: \d+(, backup)?"
)


def _record_lists(domain: Domain, match: re.Match[str]) -> None:
    """Keep collections reported by a list heading or a zero count."""
    fields = match.groupdict()
    kind = fields.get("kind")
    if kind == "ACs" or fields.get("acs") == "0":
        domain.setdefault("acs", {})
    if kind == "Access PWs" or fields.get("pws") == "0":
        domain.setdefault("access_pws", {})
    if kind in {"VFIs", "Access VFIs"} or fields.get("vfis") == "0":
        domain.setdefault("vfis", {})
    if kind == "EVPNs":
        domain.setdefault("evpn_states", [])


def _record_policy(domain: Domain, m: re.Match[str]) -> None:
    domain.update(mac_aging_time_seconds=int(m[1]), mac_limit=int(m[2]))
    if m[3] != "none":
        domain["mac_limit_action"] = m[3]
    if m[4] != "none":
        domain["mac_limit_notification"] = m[4]


def _parse_domain(state: str, lines: list[str]) -> Domain:
    domain: Domain = {"state": state}
    vfi: Vfi | None = None
    for line in lines:
        if m := _POLICY.match(line):
            _record_policy(domain, m)
        elif m := detail._EVPN_RE.match(line):
            domain.setdefault("evpn_states", []).append(m["state"])
        elif m := _AC.match(line):
            name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
            domain.setdefault("acs", {})[name] = m[2]
        elif m := detail._COUNTS_RE.match(line):
            _record_lists(domain, m)
        elif m := detail._LIST_RE.match(line):
            vfi = None
            _record_lists(domain, m)
        elif m := detail._VFI_RE.match(line):
            vfi = {"state": m["state"]}
            domain.setdefault("vfis", {})[m["name"]] = vfi
        elif m := _PW.match(line):
            wires = (
                vfi.setdefault("pseudowires", {})
                if vfi is not None
                else domain.setdefault("access_pws", {})
            )
            wires.setdefault(m[1], {})[m[2]] = {"state": m[3], "backup": bool(m[4])}
    return domain


@register(OS.CISCO_IOSXR, "show l2vpn bridge-domain")
class ShowL2vpnBridgeDomainParser(
    BaseParser[ShowL2vpnBridgeDomainResult, "ShowL2vpnBridgeDomainResultWithNulls"]
):
    """Read the summary blocks without relying on router-assigned indices."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnBridgeDomainResult:
        """Resolve wire scope from the current list and VFI header."""
        domains: dict[str, Domain] = {}
        names: dict[str, None] = {}
        for m, lines in detail.domain_blocks(output):
            domains[f"{m['group']}:{m['name']}"] = _parse_domain(m["state"], lines)
            names[m["name"]] = None
        if not domains:
            msg = "No bridge domains found"
            raise ValueError(msg)
        return {"bridge_domains": domains, "bridge_domain_names": list(names)}
