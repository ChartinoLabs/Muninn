"""Parse IOS-XE AutoVPN registry information and session tables."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported, table_fields
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_autovpn_session import (
        ShowCryptoAutovpnSessionResultWithNulls,
    )

WanName = Annotated[str, SchemaDoc("WAN label in a registry table, such as WAN-1.")]
RegistryNumber = Annotated[str, SchemaDoc("VPN registry number.")]
PeerNumber = Annotated[str, SchemaDoc("AutoVPN peer number.")]
LocalWanNumber = Annotated[str, SchemaDoc("Local WAN number in the session table.")]
PeerWanNumber = Annotated[str, SchemaDoc("Peer WAN number in the session table.")]


class Endpoint(TypedDict):
    """One IP:port column."""

    address: str
    port: NotRequired[int]


class LocalWan(TypedDict):
    """Local interface and private endpoint."""

    interface: NotRequired[str]
    private: NotRequired[Endpoint]
    nat_type: NotRequired[str]


class Registration(TypedDict):
    """Status and public endpoint reported by one registry."""

    status: NotRequired[str]
    public: NotRequired[Endpoint]


class Registry(TypedDict):
    """Registry endpoint and its view of each local WAN."""

    endpoint: NotRequired[Endpoint]
    local_wans: NotRequired[dict[WanName, Registration]]


class LocalInformation(TypedDict):
    """Local AutoVPN identity, WANs, and registries."""

    device_number: NotRequired[str]
    id: NotRequired[str]
    role: NotRequired[str]
    local_wans: NotRequired[dict[WanName, LocalWan]]
    registries: NotRequired[dict[RegistryNumber, Registry]]


class PeerWan(TypedDict):
    """Private and public endpoints learned from a registry."""

    private: NotRequired[Endpoint]
    public: NotRequired[Endpoint]


class Peer(TypedDict):
    """Peer identity and WAN endpoints by registry number."""

    id: NotRequired[str]
    role: NotRequired[str]
    peer_wans: NotRequired[dict[WanName, dict[RegistryNumber, PeerWan]]]


class Session(TypedDict):
    """Session between a local WAN and a peer WAN."""

    local: NotRequired[Endpoint]
    peer: NotRequired[Endpoint]
    session_type: NotRequired[str]
    state: NotRequired[str]
    interface: NotRequired[str]
    initiator: NotRequired[str]


SessionTable = dict[PeerNumber, dict[LocalWanNumber, dict[PeerWanNumber, Session]]]


class ShowCryptoAutovpnSessionResult(TypedDict):
    """AutoVPN sessions with optional registry and peer information."""

    local_information: NotRequired[LocalInformation]
    peers: NotRequired[dict[PeerNumber, Peer]]
    sessions: NotRequired[SessionTable]


_IDENTITY = r", ID:\s*([^,]+), Role:\s*(.+)"
_PEER_HEADER = (
    r"Peer-WAN\s+Priv-IP:port\(From Reg1\)\s+Priv-IP:port\(From Reg2\)\s+"
    r"Pub-IP:port\(From Reg1\)\s+Pub-IP:port\(From Reg2\)"
)
_SESSION_HEADER = (
    r"Peer-No\s+Local-IP:Port\s+Peer-IP:Port\s+Local-WAN#\s+Peer-WAN#\s+"
    r"Session-Type\s+State\s+Interface\s+Initiator"
)


def _endpoint(value: str, row: str) -> Endpoint:
    match = re.fullmatch(rf"({IPV4_ADDRESS}):{NUMBER}", value)
    if not match:
        raise ValueError(f"Invalid AutoVPN endpoint: {row}")
    endpoint = Endpoint(address=match[1])
    if match[2]:
        endpoint["port"] = int(match[2])
    return endpoint


def _wan_rows(lines: Lines, header: str) -> Iterator[tuple[str, list[str]]]:
    """Read a WAN table up to the next section."""
    lines.expect(SEPARATOR_DASH)
    seen: set[str] = set()
    while match := lines.take(r"WAN-\d+\s+.+"):
        row = match[0]
        if re.fullmatch(rf"WAN-\d+\s+{INTERFACE_NAME}", row) and re.match(
            rf"{IPV4_ADDRESS}:", lines.next_line
        ):
            row += " " + lines.rows.popleft()
        cells = table_fields(row, header)
        if cells[0] in seen:
            raise ValueError(f"Duplicate AutoVPN WAN: {row}")
        seen.add(cells[0])
        yield row, cells


def _registry(lines: Lines, header: re.Match[str]) -> Registry:
    registry = Registry()
    if is_reported(header[2]):
        registry["endpoint"] = _endpoint(header[2], header[0])
    columns = lines.take(r"Local-WAN\s+Status\s+Public-IP:Port")
    if not columns:
        return registry
    registry["local_wans"] = {}
    for row, (wan, status, public) in _wan_rows(lines, columns[0]):
        entry = Registration()
        if is_reported(status):
            entry["status"] = status
        if is_reported(public):
            entry["public"] = _endpoint(public, row)
        registry["local_wans"][wan] = entry
    return registry


def _identity(header: re.Match[str], entry: LocalInformation | Peer) -> None:
    if is_reported(header[2]):
        entry["id"] = header[2]
    if is_reported(header[3]):
        entry["role"] = header[3]


def _local_wans(lines: Lines) -> dict[str, LocalWan]:
    columns = lines.expect(r"Local-WAN\s+Interface\s+Private-IP:Port\s+NAT-Type")
    wans: dict[str, LocalWan] = {}
    for row, (wan, interface, private, nat) in _wan_rows(lines, columns[0]):
        entry = LocalWan()
        if is_reported(interface):
            entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
        if is_reported(private):
            entry["private"] = _endpoint(private, row)
        if is_reported(nat):
            entry["nat_type"] = nat
        wans[wan] = entry
    return wans


def _local_information(lines: Lines) -> LocalInformation:
    header = lines.expect(rf"Device Number:\s*{NUMBER}" + _IDENTITY)
    local = LocalInformation()
    if header[1]:
        local["device_number"] = header[1]
    _identity(header, local)
    if lines.take("Local-WAN info learnt from VPN Registries:"):
        local["local_wans"] = _local_wans(lines)
    while registry := lines.take(r"VPN Registry-(\d+)\s+(\S+)"):
        registries = local.setdefault("registries", {})
        if registry[1] in registries:
            raise ValueError(f"Duplicate AutoVPN registry: {registry[0]}")
        registries[registry[1]] = _registry(lines, registry)
    return local


def _peers(lines: Lines) -> dict[str, Peer]:
    peers: dict[str, Peer] = {}
    while header := lines.take(r"Peer Number:\s*(\d+)" + _IDENTITY):
        if header[1] in peers:
            raise ValueError(f"Duplicate AutoVPN peer: {header[0]}")
        peer = Peer()
        _identity(header, peer)
        peers[header[1]] = peer
        if not (columns := lines.take(_PEER_HEADER)):
            continue
        peer["peer_wans"] = {}
        # Keep each "(From RegN)" inside its column when locating blank cells.
        for row, cells in _wan_rows(lines, columns[0].replace("From ", "From_")):
            endpoints: dict[str, PeerWan] = {}
            # Private columns come first, then public, in the same registry order.
            for index in (1, 2):
                entry = PeerWan()
                if is_reported(cells[index]):
                    entry["private"] = _endpoint(cells[index], row)
                if is_reported(cells[index + 2]):
                    entry["public"] = _endpoint(cells[index + 2], row)
                if entry:
                    endpoints[str(index)] = entry
            peer["peer_wans"][cells[0]] = endpoints
    return peers


def _session(row: str, cells: list[str]) -> Session:
    entry = Session()
    if is_reported(cells[1]):
        entry["local"] = _endpoint(cells[1], row)
    if is_reported(cells[2]):
        entry["peer"] = _endpoint(cells[2], row)
    if is_reported(cells[5]):
        entry["session_type"] = cells[5]
    if is_reported(cells[6]):
        entry["state"] = cells[6]
    if is_reported(cells[7]):
        entry["interface"] = canonical_interface_name(cells[7], os=OS.CISCO_IOSXE)
    if is_reported(cells[8]):
        entry["initiator"] = cells[8]
    return entry


def _sessions(lines: Lines) -> SessionTable:
    header = lines.expect(_SESSION_HEADER)
    lines.expect(SEPARATOR_DASH)
    sessions: SessionTable = {}
    for row in lines.rows:
        cells = table_fields(row, header[0])
        if not all(cells[i].isdecimal() for i in (0, 3, 4)):
            raise ValueError(f"Invalid AutoVPN session: {row}")
        pairs = sessions.setdefault(cells[0], {}).setdefault(cells[3], {})
        if cells[4] in pairs:
            raise ValueError(f"Duplicate AutoVPN session: {row}")
        pairs[cells[4]] = _session(row, cells)
    return sessions


@register(
    OS.CISCO_IOSXE,
    r"show crypto autovpn session peerno (?P<peer_number>\d+)",
    doc_template="show crypto autovpn session peerno <peer-number>",
)
@register(OS.CISCO_IOSXE, "show crypto autovpn session")
class ShowCryptoAutovpnSessionParser(
    BaseParser[
        ShowCryptoAutovpnSessionResult, "ShowCryptoAutovpnSessionResultWithNulls"
    ]
):
    """Read the full AutoVPN report or the session table for a single peer."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoAutovpnSessionResult:
        """Keep registry WAN labels distinct from session WAN numbers."""
        lines = Lines(output, r"show crypto autovpn session(?: peerno \d+)?")
        result = ShowCryptoAutovpnSessionResult()
        if lines.take("Local Information:"):
            result["local_information"] = _local_information(lines)
            if lines.take("Peers learnt from VPN Registries:"):
                result["peers"] = _peers(lines)
            if not lines.rows:
                return result
            lines.expect("Session Details:")
        result["sessions"] = _sessions(lines)
        return result
