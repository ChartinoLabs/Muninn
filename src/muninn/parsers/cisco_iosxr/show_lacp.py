"""Parse IOS-XR `show lacp`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lacp import ShowLacpResultWithNulls


class PortInfo(TypedDict):
    """LACP identifiers and flags."""

    rate_seconds: NotRequired[int]
    state: str
    port_id: str
    key: str
    system_id: str


class Member(TypedDict):
    """Member and partner state."""

    actor: PortInfo
    partner: NotRequired[PortInfo]
    receive: NotRequired[str]
    period: NotRequired[str]
    selection: NotRequired[str]
    mux: NotRequired[str]
    actor_churn: NotRequired[str]
    partner_churn: NotRequired[str]


class Peer(TypedDict):
    """Remote mLACP ports."""

    iccp_group: int
    ports: dict[InterfaceName, Member]


class Bundle(TypedDict):
    """Bundle ports by owner."""

    iccp_group: NotRequired[int]
    local: NotRequired[dict[InterfaceName, Member]]
    peers: NotRequired[dict[NeighborAddress, Peer]]


class ShowLacpResult(TypedDict):
    """LACP by bundle."""

    bundles: dict[InterfaceName, Bundle]


def _info(fields: list[str], *, remote: bool) -> PortInfo:
    if remote and len(fields) == 4:
        rate = ""
        state, port, key, system = fields
    else:
        rate, state, port, key, system = fields
    entry = PortInfo(state=state, port_id=port, key=key, system_id=system)
    if rate not in {"", "-", "None", "N/A"}:
        entry["rate_seconds"] = int(rate.removesuffix("s"))
    return entry


def _status(member: Member | None, fields: list[str]) -> None:
    if member is None or "receive" in member:
        raise ValueError("Missing or duplicate LACP status association")
    receive, period, selection, mux, actor, partner = fields
    member["receive"] = receive
    member["selection"] = selection
    member["mux"] = mux
    if period not in {"-", "None", "N/A"}:
        member["period"] = period
    if actor not in {"-", "None", "N/A"}:
        member["actor_churn"] = actor
    if partner not in {"-", "None", "N/A"}:
        member["partner_churn"] = partner


def _read_bundle(bundle: Bundle, lines: list[str]) -> None:
    local: dict[str, Member] = {}
    ports = local
    current: Member | None = None
    status = False
    for line in lines:
        if line.startswith("Port "):
            status = "Receive" in line
            current = None
        elif line == "Local":
            ports = local
            current = None
        elif match := re.fullmatch(
            r"mLACP Peer (\S+) \(ICCP Group (\d+)\)(?: \([^)]+\))*", line
        ):
            peer, group = match.groups()
            ports = bundle.setdefault("peers", {}).setdefault(
                peer, Peer(iccp_group=int(group), ports={})
            )["ports"]
            current = None
        elif line:
            name, *fields = line.split()
            current = _port(
                ports,
                current,
                name,
                fields,
                status=status,
                remote=ports is not local,
            )
    if local or "Local" in lines:
        bundle["local"] = local


def _port(
    ports: dict[str, Member],
    current: Member | None,
    name: str,
    fields: list[str],
    *,
    status: bool,
    remote: bool,
) -> Member | None:
    if name == "Partner":
        if current is None:
            raise ValueError("Orphan LACP partner")
        current["partner"] = _info(fields, remote=remote)
        current = None
    elif name == "mLACP" and fields[:1] == ["Peer"]:
        raise ValueError("Invalid mLACP peer header")
    elif INTERFACE_NAME_RE.fullmatch(name):
        name = canonical_interface_name(name, os=OS.CISCO_IOSXR)
        if status:
            _status(ports.get(name), fields)
        else:
            if name in ports:
                raise ValueError(f"Duplicate LACP actor: {name}")
            current = Member(actor=_info(fields, remote=remote))
            ports[name] = current
    return current


@register(
    OS.CISCO_IOSXR,
    r"show lacp(?: (?P<interface>[a-zA-Z-]+ ?\d\S*))?",
    doc_template="show lacp [<interface>]",
)
class ShowLacpParser(BaseParser[ShowLacpResult, "ShowLacpResultWithNulls"]):
    """Parse show lacp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpResult:
        """Extract lacp data."""
        bundles: dict[str, Bundle] = {}
        lines: list[str] = []
        bundle: Bundle | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if match := re.fullmatch(
                r"(Bundle-Ether\d+)(?: \(ICCP Group (\d+)\))?(?: \([^)]+\))*", line
            ):
                if bundle is not None:
                    _read_bundle(bundle, lines)
                name, group = match.groups()
                bundle = Bundle()
                if group:
                    bundle["iccp_group"] = int(group)
                name = canonical_interface_name(name, os=OS.CISCO_IOSXR)
                if name in bundles:
                    raise ValueError(f"Duplicate LACP bundle: {name}")
                bundles[name] = bundle
                lines = []
            elif bundle is not None:
                lines.append(line)
        if bundle is None:
            raise ValueError("No LACP bundles")
        _read_bundle(bundle, lines)
        return {"bundles": bundles}
