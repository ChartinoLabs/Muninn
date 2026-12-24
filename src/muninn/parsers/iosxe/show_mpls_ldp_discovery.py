"""Parse IOS-XE show mpls ldp discovery."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import (
    InterfaceName,
    LdpPeerId,
    SchemaDoc,
    SourceAddress,
    VrfNameOrDefault,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import LDP_ID, MplsLines
from .show_mpls_ldp_neighbor_detail import LdpPassword

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_ldp_discovery import (
        ShowMplsLdpDiscoveryResultWithNulls,
    )


LocalLdpId = Annotated[str, SchemaDoc("Local LDP identifier including label space.")]
TargetAddress = Annotated[str, SchemaDoc("Target IPv4 address of the targeted hello.")]


class Peer(TypedDict):
    """Discovered peer and proposed hold times."""

    protocol: str
    note: NotRequired[str]
    source_address: NotRequired[str]
    transport_address: NotRequired[str]
    hold_time_seconds: NotRequired[int]
    local_hold_time_seconds: NotRequired[int]
    peer_hold_time_seconds: NotRequired[int]
    reachable_via: NotRequired[str]
    password: NotRequired[LdpPassword]


class Source(TypedDict):
    """Link or targeted hello source."""

    protocol: str
    direction: str
    mode: NotRequired[str]
    enabled: NotRequired[str]
    enabled_by: NotRequired[list[str]]
    hello_interval_ms: NotRequired[int]
    transport_address: NotRequired[str]
    peers: NotRequired[dict[LdpPeerId, Peer]]
    clients: NotRequired[list[str]]


class Discovery(TypedDict):
    """Discovery sources for one local LDP identifier."""

    interfaces: NotRequired[dict[InterfaceName, Source]]
    targeted_hellos: NotRequired[dict[SourceAddress, dict[TargetAddress, Source]]]


ShowMplsLdpDiscoveryResult = dict[VrfNameOrDefault, dict[LocalLdpId, Discovery]]
_INTERFACE = rf"({INTERFACE_NAME}) \((\w+)\):\s*(\S+)"
_TARGET = (
    rf"({IPV4_ADDRESS}) -> ({IPV4_ADDRESS}) "
    r"\((\w+)\): (\S+), (\S+)"
)
_HOLD = r"Hold time: (\d+) sec; Proposed local/peer: (\d+)/(\d+) sec"


def _peer(lines: MplsLines, protocol: str) -> Peer:
    peer = Peer(protocol=protocol)
    if addresses := lines.accept(
        rf"Src IP addr: ({IPV4_ADDRESS}); Transport IP addr: ({IPV4_ADDRESS})"
    ):
        peer["source_address"] = addresses[1]
        peer["transport_address"] = addresses[2]
        hold = lines.take(_HOLD)
        peer["hold_time_seconds"] = int(hold[1])
        peer["local_hold_time_seconds"] = int(hold[2])
        peer["peer_hold_time_seconds"] = int(hold[3])
        peer["reachable_via"] = lines.take(rf"Reachable via ({IPV4_PREFIX})")[1]
        password = lines.take(r"Password: ((?:not )?required), ([^,]+), (.+)")
        peer["password"] = LdpPassword(
            required=password[1] == "required", status=password[3]
        )
        if password[2] != "none":
            peer["password"]["source"] = password[2]
    return peer


def _source(lines: MplsLines, protocol: str, direction: str) -> Source:
    source = Source(protocol=protocol, direction=direction)
    if enabled := lines.accept(r"Enabled: (.+)"):
        source["enabled"] = enabled[1]
    if enabled_by := lines.accept(r"Enabled by: (.+)"):
        source["enabled_by"] = [
            name.strip() for name in enabled_by[1].split(",") if name.strip()
        ]
    if hello := lines.accept(
        rf"Hello interval: (\d+) ms; Transport IP addr: ({IPV4_ADDRESS})"
    ):
        source["hello_interval_ms"] = int(hello[1])
        source["transport_address"] = hello[2]
    while row := lines.accept(rf"(LDP|TDP) Id:\s*({LDP_ID})(?:; (.+))?"):
        peers = source.setdefault("peers", {})
        if row[2] in peers:
            raise ValueError(f"Duplicate discovery peer: {row[0]}")
        peers[row[2]] = _peer(lines, row[1])
        if row[3]:
            peers[row[2]]["note"] = row[3]
    if clients := lines.accept(r"Clients: (\w+(?:, \w+)*)"):
        source["clients"] = clients[1].split(", ")
    return source


def _interfaces(lines: MplsLines) -> dict[str, Source]:
    interfaces: dict[str, Source] = {}
    while row := lines.accept(_INTERFACE):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        if name in interfaces:
            raise ValueError(f"Duplicate discovery interface: {row[0]}")
        interfaces[name] = _source(lines, row[2], row[3])
    if not interfaces:
        raise ValueError(
            f"Expected discovery interface at {lines.line or 'end of output'}"
        )
    return interfaces


def _discovery(lines: MplsLines) -> Discovery:
    lines.take("Discovery Sources:")
    entry: Discovery = {}
    if lines.accept("Interfaces:"):
        entry["interfaces"] = _interfaces(lines)
    if lines.accept("Targeted Hellos:"):
        targets = entry["targeted_hellos"] = {}
        while row := lines.accept(_TARGET):
            destinations = targets.setdefault(row[1], {})
            if row[2] in destinations:
                raise ValueError(f"Duplicate targeted hello: {row[0]}")
            source = _source(lines, row[3], row[5])
            source["mode"] = row[4]
            destinations[row[2]] = source
        if not targets:
            raise ValueError(
                f"Expected targeted hello at {lines.line or 'end of output'}"
            )
    return entry


@register(OS.CISCO_IOSXE, "show mpls ldp discovery all detail")
@register(OS.CISCO_IOSXE, "show mpls ldp discovery all")
@register(OS.CISCO_IOSXE, "show mpls ldp discovery")
class ShowMplsLdpDiscoveryParser(
    BaseParser[ShowMplsLdpDiscoveryResult, "ShowMplsLdpDiscoveryResultWithNulls"]
):
    """Parse discovery by VRF and local LDP identifier."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLdpDiscoveryResult:
        """Read each local identifier and its discovery sources."""
        lines = MplsLines(output)
        result: ShowMplsLdpDiscoveryResult = {}
        while lines.line:
            header = lines.take(r"(?:VRF (\S+):\s*)?Local LDP Identifier:")
            identifiers = result.setdefault(header[1] or "default", {})
            local = lines.take(LDP_ID)[0]
            if local in identifiers:
                raise ValueError(f"Duplicate local LDP identifier: {local}")
            identifiers[local] = _discovery(lines)
        if not result:
            raise ValueError("No local LDP identifier")
        return result
