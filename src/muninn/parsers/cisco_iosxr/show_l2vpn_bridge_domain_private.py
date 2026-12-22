"""Operational signals in IOS-XR private bridge-domain detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr import show_l2vpn_bridge_domain_detail as detail
from muninn.parsers.cisco_iosxr.show_l2vpn_bridge_domain_detail import (
    BridgeDomain,
    PwId,
    VfiName,
)
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_bridge_domain_private import (
        ShowL2vpnBridgeDomainPrivateResultWithNulls,
    )


class Circuit(TypedDict):
    """AC manager and configured VLAN rewrite."""

    state: str
    manager_state: NotRequired[str]
    pushes: NotRequired[int]
    pops: NotRequired[int]


class Wire(TypedDict):
    """Service state and underlying signaling session."""

    state: str
    ldp_session_state: NotRequired[str]


class Domain(TypedDict):
    """Private data without event histories, indices or handles."""

    state: str
    vine_state: NotRequired[str]
    acs: NotRequired[dict[InterfaceName, Circuit]]
    pseudowires: NotRequired[dict[NeighborAddress, dict[PwId, Wire]]]
    vfis: NotRequired[dict[VfiName, str]]


class ShowL2vpnBridgeDomainPrivateResult(TypedDict):
    """A bare name may select domains in different bridge groups."""

    bridge_domains: dict[BridgeDomain, Domain]


_MANAGER = re.compile(r"AC Manager state: (?:state )?([^,]+),")
_REWRITE = re.compile(r"Pushes: (\d+), Pops: (\d+)")


def _rewrite_and_manager(ac: Circuit, line: str) -> None:
    if m := _MANAGER.match(line):
        ac["manager_state"] = m[1]
    elif m := _REWRITE.match(line):
        ac.update(pushes=int(m[1]), pops=int(m[2]))


def _record_lists(domain: Domain, match: re.Match[str]) -> None:
    """Keep collections reported by a list heading or a zero count."""
    fields = match.groupdict()
    kind = fields.get("kind")
    if kind == "ACs" or fields.get("acs") == "0":
        domain.setdefault("acs", {})
    if kind == "Access PWs" or fields.get("pws") == "0":
        domain.setdefault("pseudowires", {})
    if kind in {"VFIs", "Access VFIs"} or fields.get("vfis") == "0":
        domain.setdefault("vfis", {})


def _parse_domain(state: str, lines: list[str]) -> Domain:
    domain: Domain = {"state": state}
    ac: Circuit | None = None
    pw: Wire | None = None
    for line in lines:
        if line.startswith("VINE state: "):
            domain["vine_state"] = line.removeprefix("VINE state: ")
        elif m := detail._COUNTS_RE.match(line):
            _record_lists(domain, m)
        elif m := detail._LIST_RE.match(line):
            _record_lists(domain, m)
            ac = pw = None
        elif m := detail._VFI_RE.match(line):
            domain.setdefault("vfis", {})[m["name"]] = m["state"]
            ac = pw = None
        elif m := detail._AC_RE.match(line):
            ac = {"state": m["state"]}
            name = canonical_interface_name(m["intf"], os=OS.CISCO_IOSXR)
            domain.setdefault("acs", {})[name] = ac
            pw = None
        elif m := detail._PW_RE.match(line):
            pw = {"state": m["state"]}
            domain.setdefault("pseudowires", {}).setdefault(m["neighbor"], {})[
                m["pw_id"]
            ] = pw
            ac = None
        elif ac is not None:
            _rewrite_and_manager(ac, line)
        elif pw is not None and line.startswith("LDP session state: "):
            pw["ldp_session_state"] = line.removeprefix("LDP session state: ")
    return domain


@register(
    OS.CISCO_IOSXR,
    r"show l2vpn bridge-domain bd-name (?P<bd>\S+) detail private "
    r"no-statistics location (?P<location>\S+)",
)
class ShowL2vpnBridgeDomainPrivateParser(
    BaseParser[
        ShowL2vpnBridgeDomainPrivateResult,
        "ShowL2vpnBridgeDomainPrivateResultWithNulls",
    ]
):
    """Read private fields only in the corresponding service block."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnBridgeDomainPrivateResult:
        """Use the detail grammar up to the additional private header fields."""
        domains: dict[str, Domain] = {}
        for m, lines in detail.domain_blocks(output):
            domains[f"{m['group']}:{m['name']}"] = _parse_domain(m["state"], lines)
        if not domains:
            msg = "No private bridge domains found"
            raise ValueError(msg)
        return {"bridge_domains": domains}
