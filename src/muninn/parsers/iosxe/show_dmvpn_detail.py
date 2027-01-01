"""Parse tunnel, NHRP, and crypto session details from IOS-XE show dmvpn detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios import show_crypto_session_detail as crypto
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._dmvpn import TUNNEL_TYPE, NbmaAddress, Target, ipv6_peers
from ._fields import add, blocks, cli_lines, sparse_row
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dmvpn_detail import ShowDmvpnDetailResultWithNulls

NhsAddress = Annotated[str, SchemaDoc("Next hop server's tunnel address.")]


class Nhs(TypedDict):
    """Next hop server mapping and registration status."""

    status: str
    nbma_address: str
    priority: NotRequired[int]
    cluster: NotRequired[int]


class DetailTarget(Target):
    """Numbered IPv6 targets can share an NBMA address."""

    peer_number: NotRequired[int]


class DetailPeer(TypedDict):
    """Target networks advertised by one NBMA peer."""

    targets: dict[Prefix, DetailTarget]


class TunnelDetail(TypedDict):
    """Interface and NHRP data for one tunnel address family."""

    state: str
    line_protocol: str
    address: str
    vrf: str
    tunnel_source: str
    tunnel_destination: str
    tunnel_vrf: str
    protocol_transport: str
    protect: NotRequired[str]
    interface_state_control: NotRequired[str]
    nhrp_event_publisher: NotRequired[str]
    nhs: NotRequired[dict[NhsAddress, Nhs]]
    type: str
    total_nbma_peers: NotRequired[int]
    peers: dict[NbmaAddress, DetailPeer]


class Flow(TypedDict):
    """DMVPN IPsec flow and outbound security association."""

    active_sas: NotRequired[int]
    origin: NotRequired[str]
    inbound: NotRequired[crypto.ReportedTraffic]
    outbound: NotRequired[crypto.ReportedTraffic]
    outbound_spi: NotRequired[str]
    transform: NotRequired[str]


class Session(TypedDict):
    """One crypto session, including any reference from a shared tunnel."""

    session_id: NotRequired[int]
    ike_sa: crypto.IkeSaEntry
    status: str
    fvrf: NotRequired[str]
    phase1_id: NotRequired[str]
    ipsec_flow: NotRequired[dict[crypto.FlowRule, Flow]]
    socket_state: NotRequired[str]
    shared: NotRequired[bool]


class Interface(TypedDict):
    """Tunnel families and the sessions shared between them."""

    address_families: dict[AddressFamily, TunnelDetail]
    crypto_sessions: NotRequired[dict[crypto.RemoteAddress, Session]]


class ShowDmvpnDetailResult(TypedDict):
    """Tunnel details by interface."""

    interfaces: dict[InterfaceName, Interface]


_INTERFACE = (
    rf"Interface ({INTERFACE_NAME}) is (.+?)/([^,]+), Addr\. is ({IP_ADDRESS}), "
    r'VRF "([^"]+)"'
)
_NHS = (
    rf"({IP_ADDRESS})\s+(\S+)\s+NBMA Address: ({IP_ADDRESS}) "
    rf"priority = {NUMBER} cluster = {NUMBER}"
)
_NBMA = rf"{NUMBER}\s+({IP_ADDRESS})"
_PEER_ADDRESSES = rf"(?:{_NBMA}\s+)?({IPV4_ADDRESS})"
_IPV4_PEER = (
    rf"{_PEER_ADDRESSES}\s+"
    rf"(\S+)\s+(\S+)\s+(?:(\S+)\s+)?({IPV4_PREFIX})"
)


def _ipv4_row(lines: Lines) -> re.Match[str]:
    # The divider gives widths of 5, 8 and 5 for State, UpDn Tm and Attrb.
    # Anchor them to the tunnel address even on a continuation line.
    if addresses := re.match(_PEER_ADDRESSES, lines.next_line):
        end = addresses.end()
        lines.rows[0] = sparse_row(lines.next_line, (end, end + 6, end + 15, end + 21))
    return lines.expect(_IPV4_PEER)


def _ipv4_peers(lines: Lines) -> dict[str, DetailPeer]:
    peers: dict[str, DetailPeer] = {}
    lines.take(
        r"# Ent\s+Peer NBMA Addr\s+Peer Tunnel Add"
        r"\s+State\s+UpDn Tm\s+Attrb\s+Target Network"
    )
    lines.take(r"[- ]+")
    nbma = count = None
    while lines.rows:
        # Wide NBMA addresses wrap. Further targets can omit both leading cells.
        if wrapped := lines.take(_NBMA):
            if not re.match(rf"{IPV4_ADDRESS}\s", lines.next_line):
                raise ValueError(f"Missing DMVPN target after: {wrapped[0]}")
            count, nbma = wrapped.groups()
        row = _ipv4_row(lines)
        if row[2]:
            count, nbma = row[1], row[2]
        if nbma is None:
            raise ValueError(f"Missing NBMA address: {row[0]}")
        target = DetailTarget(peer_tunnel_address=row[3])
        if count:
            target["entry_count"] = int(count)
        if has_value(row[4]):
            target["state"] = row[4]
        if has_value(row[5]):
            target["uptime"] = row[5]
        if row[6] and has_value(row[6]):
            target["attribute"] = row[6]
        peer = peers.setdefault(nbma, DetailPeer(targets={}))
        add(peer["targets"], row[7], target, row[0])
    return peers


def _ipv6_peers(lines: Lines) -> dict[str, DetailPeer]:
    peers: dict[str, DetailPeer] = {}
    for nbma, numbered in ipv6_peers(lines):
        peer = peers.setdefault(nbma, DetailPeer(targets={}))
        for prefix, values in numbered["targets"].items():
            target = DetailTarget(**values, peer_number=numbered["peer_number"])
            add(peer["targets"], prefix, target, prefix)
    return peers


def _servers(lines: Lines, family: str) -> dict[str, Nhs]:
    servers: dict[str, Nhs] = {}
    if lines.take(rf"{family} NHS:"):
        while lines.rows and not lines.next_line.startswith("Type:"):
            row = lines.expect(_NHS)
            server = Nhs(status=row[2], nbma_address=row[3])
            if row[4]:
                server["priority"] = int(row[4])
            if row[5]:
                server["cluster"] = int(row[5])
            add(servers, row[1], server, row[0])
    return servers


def _tunnel(header: re.Match[str], rows: list[str], family: str) -> TunnelDetail:
    lines = Lines.from_rows(rows)
    endpoints = lines.expect(
        r'Tunnel Src\./Dest\. addr: (\S+)/(\S+), Tunnel VRF "([^"]+)"'
    )
    protocol = lines.expect(r'Protocol/Transport: "([^"]+)"(?:, Protect "([^"]*)")?')
    control = lines.value(r"Interface State Control: (.+)")
    publisher = lines.value(r"nhrp event-publisher\s*: (.+)")
    servers = _servers(lines, family)
    info = lines.expect(TUNNEL_TYPE)
    peers = _ipv6_peers(lines) if family == "IPv6" else _ipv4_peers(lines)
    tunnel = TunnelDetail(
        state=header[2],
        line_protocol=header[3],
        address=header[4],
        vrf=header[5],
        tunnel_source=endpoints[1],
        tunnel_destination=endpoints[2],
        tunnel_vrf=endpoints[3],
        protocol_transport=protocol[1],
        type=info[1],
        peers=peers,
    )
    if control:
        tunnel["interface_state_control"] = control
    if publisher:
        tunnel["nhrp_event_publisher"] = publisher
    if protocol[2] and has_value(protocol[2]):
        tunnel["protect"] = protocol[2]
    if info[2]:
        tunnel["total_nbma_peers"] = int(info[2])
        if int(info[2]) and not peers:
            raise ValueError(f"Missing peers: {info[0]}")
    if servers:
        tunnel["nhs"] = servers
    return tunnel


# Keep table rows intact, including malformed ones. Ignore interleaved log
# messages and unrelated informational fields, never a known report label.
_LABEL = re.compile(
    r"Interface\b|Tunnel\b|Protocol/Transport|nhrp\b|IPv[46]\b|Type:|# Ent"
    r"|(?:Shared session|Session|Session ID):|IKE(?:v\d+)? SA:|Capabilities:"
    r"|Crypto Session Status:|fvrf:|IPSEC FLOW:|Active SAs:|Inbound:|Outbound:"
    r"|Outbound SPI\s*:|Socket State:|Pending DMVPN Sessions:"
)


def _data_rows(rows: list[str]) -> list[str]:
    return [
        row
        for row in rows
        if _LABEL.match(row) or not re.match(r"%|[A-Za-z][\w -]+(?::\s| is )", row)
    ]


_TRAFFIC = crypto.TRAFFIC_PATTERN.format(number=rf"\d+|{PLACEHOLDER}")


def _flow(lines: Lines) -> Flow:
    flow = Flow()
    if active := lines.take(rf"Active SAs:\s+{NUMBER},\s+origin:\s+(.+)"):
        if active[1]:
            flow["active_sas"] = int(active[1])
        if has_value(active[2]):
            flow["origin"] = active[2]
    while traffic := lines.take(_TRAFFIC):
        if traffic[1] == "Inbound":
            if "inbound" in flow:
                raise ValueError(f"Duplicate inbound traffic: {traffic[0]}")
            flow["inbound"] = crypto.flow_traffic(traffic)
        else:
            if "outbound" in flow:
                raise ValueError(f"Duplicate outbound traffic: {traffic[0]}")
            flow["outbound"] = crypto.flow_traffic(traffic)
    if spi := lines.take(r"Outbound SPI\s*: (0x[\da-fA-F]+), transform\s*: (.+)"):
        flow["outbound_spi"] = spi[1]
        flow["transform"] = spi[2]
    return flow


def _ike(lines: Lines) -> crypto.IkeSaEntry:
    ike = crypto.ike_sa_entry(lines.expect(crypto.IKE_SA_RE.pattern))
    if detail := lines.take(rf"Capabilities:(\S*)\s+connid:{NUMBER}\s+lifetime:(\S+)"):
        if detail[1] != "(none)" and has_value(detail[1]):
            ike["capabilities"] = detail[1]
        if detail[2]:
            ike["connid"] = int(detail[2])
        if has_value(detail[3]):
            ike["lifetime"] = detail[3]
    return ike


def _session(lines: Lines) -> Session:
    session_id = lines.number(r"Session ID: (.+)")
    ike = _ike(lines)
    status = lines.expect(r"Crypto Session Status: (.+)")
    session = Session(ike_sa=ike, status=status[1])
    if session_id is not None:
        session["session_id"] = session_id
    if phase := lines.take(r"fvrf: (\S+),\s+Phase1_id: (\S+)"):
        if phase[1] != "(none)" and has_value(phase[1]):
            session["fvrf"] = phase[1]
        if phase[2] != "(none)" and has_value(phase[2]):
            session["phase1_id"] = phase[2]
    while rule := lines.take(crypto.IPSEC_FLOW_RE.pattern):
        add(session.setdefault("ipsec_flow", {}), rule[1], _flow(lines), rule[0])
    if state := lines.value(r"Socket State: (.+)"):
        session["socket_state"] = state
    lines.finish()
    return session


def _crypto(rows: list[str], interfaces: dict[str, Interface]) -> None:
    # Handles only link references to earlier sessions. They are not stable IDs.
    handles: dict[tuple[str, str], Session] = {}
    crypto.join_wrapped_endpoints(rows)
    data = [
        line
        for line in rows
        if line and line != "Pending DMVPN Sessions:" and not re.fullmatch("-+", line)
    ]
    for header, body in blocks(data, rf"Interface: ({INTERFACE_NAME})"):
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        lines = Lines.from_rows(body)
        if name not in interfaces:
            raise ValueError(f"Unknown tunnel: {header[0]}")
        sessions = interfaces[name].setdefault("crypto_sessions", {})
        if shared := lines.take(r"Shared session: \[(\S+)\] printed earlier"):
            lines.finish()
            session = handles.get((name, shared[1]))
            if session is None:
                raise ValueError(f"Unknown shared session: {shared[0]}")
            session["shared"] = True
            continue
        handle = lines.expect(r"Session: \[(\S+)\]")
        session = _session(lines)
        if (name, handle[1]) in handles:
            raise ValueError(f"Duplicate session: {handle[0]}")
        handles[name, handle[1]] = session
        remote = session["ike_sa"]["remote_address"]
        add(sessions, remote, session, remote)


@register(OS.CISCO_IOSXE, "show dmvpn detail")
class ShowDmvpnDetailParser(
    BaseParser[ShowDmvpnDetailResult, "ShowDmvpnDetailResultWithNulls"]
):
    """Read the detailed tunnel blocks and their crypto sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VPN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDmvpnDetailResult:
        """Keep both families of each interface and each target per NBMA peer."""
        rows = cli_lines(output)
        sessions = []
        for i, line in enumerate(rows):
            if re.fullmatch(r"Crypto Session Details\s*:", line):
                rows, sessions = rows[:i], rows[i + 1 :]
                break
        start = next(
            (i for i, line in enumerate(rows) if re.match(r"Interface \S+ is ", line)),
            len(rows),
        )
        interfaces: dict[str, Interface] = {}
        for header, body in blocks(_data_rows(rows[start:]), _INTERFACE):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            entry = interfaces.setdefault(name, Interface(address_families={}))
            family = "IPv6" if ":" in header[4] else "IPv4"
            add(
                entry["address_families"],
                family,
                _tunnel(header, body, family),
                header[0],
            )
        if not interfaces:
            raise ValueError("Missing DMVPN tunnel details")
        _crypto(_data_rows(sessions), interfaces)
        return ShowDmvpnDetailResult(interfaces=interfaces)
