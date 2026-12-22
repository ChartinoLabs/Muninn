"""Parse IOS-XR show mpls ldp discovery."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ldp import parse_vrf
from ._mpls import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_discovery import DiscoveryWithNulls

FailureTime = Annotated[
    str, SchemaDoc("Date and time of the session connection failure.")
]
PeerId = Annotated[
    str, SchemaDoc("Peer LDP router ID and label space ID separated by a colon.")
]
SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]
TargetAddress = Annotated[str, SchemaDoc("Target IP address of the targeted hello.")]


class Failure(TypedDict):
    """Session failure keyed by event timestamp."""

    reason: str
    last_up_for: NotRequired[str]


class Peer(TypedDict, total=False):
    """Discovered neighbor."""

    source_address: str
    transport_address: str
    hold_time_seconds: int
    local_hold_time_seconds: int
    peer_hold_time_seconds: int
    expires_in_seconds: float
    established: str
    age: str
    failures: dict[FailureTime, Failure]


class Source(TypedDict):
    """Interface or targeted hello source."""

    direction: str
    interface_id: NotRequired[str]
    vrf_id: NotRequired[str]
    source_address: NotRequired[str]
    transport_address: NotRequired[str]
    hello_interval_seconds: NotRequired[int]
    hello_due_in: NotRequired[str]
    quick_start: NotRequired[str]
    mode: NotRequired[str]
    peers: NotRequired[dict[PeerId, Peer]]


class Discovery(TypedDict):
    """Local identifier and discovery sources."""

    local_ldp_id: str
    vrfs: NotRequired[dict[VrfName, dict[InterfaceName, Source]]]
    targeted_hellos: NotRequired[dict[SourceAddress, dict[TargetAddress, Source]]]


_INTERFACE = re.compile(rf"({INTERFACE_NAME})(?: \((0x[\da-fA-F]+)\))? : (.+)")
_TARGET = re.compile(rf"({IP_ADDRESS}) -> ({IP_ADDRESS}) \(([^)]+)\), (.+)")
_ADDRESSES = re.compile(
    rf"Source address: ({IP_ADDRESS}); Transport address: ({IP_ADDRESS})"
)


def _peer_field(peer: Peer, line: str) -> None:
    if m := re.fullmatch(
        r"Hold time: (\d+) sec \(local:(\d+) sec, peer:(\d+) sec\)", line
    ):
        peer.update(
            hold_time_seconds=int(m[1]),
            local_hold_time_seconds=int(m[2]),
            peer_hold_time_seconds=int(m[3]),
        )
    elif m := re.fullmatch(r"\(expiring in ([\d.]+) sec\)", line):
        peer["expires_in_seconds"] = float(m[1])
    elif m := re.fullmatch(r"Established: (.+) \((\S+) ago\)", line):
        peer.update(established=m[1], age=m[2])
    elif line == "Last session connection failures:":
        peer["failures"] = {}
    elif "failures" in peer and (m := re.fullmatch(r"(\w+ +\d+ [\d:.]+): (.+)", line)):
        if m[1] in peer["failures"]:
            raise ValueError("Duplicate failure timestamp")
        peer["failures"][m[1]] = Failure(reason=m[2])
    elif m := re.fullmatch(r"\(Last up for (\S+)\)", line):
        if not peer.get("failures"):
            raise ValueError("Missing session failure")
        next(reversed(peer["failures"].values()))["last_up_for"] = m[1]
    elif line.startswith(
        ("Hold time: ", "Established: ", "(expiring in ", "(Last up for ")
    ):
        raise ValueError("Malformed discovery timer")


def _field(source: Source, peer: Peer | None, line: str) -> Peer | None:
    if line.startswith("LDP Id:"):
        m = re.fullmatch(
            rf"LDP Id: ({IP_ADDRESS}:\d+)(?:, Transport address: ({IP_ADDRESS}))?",
            line,
        )
        if not m or m[1] in source.setdefault("peers", {}):
            raise ValueError("Invalid or duplicate LDP discovery peer")
        peer = source["peers"][m[1]] = Peer()
        if m[2]:
            peer["transport_address"] = m[2]
    elif m := _ADDRESSES.fullmatch(line):
        dest = peer if peer is not None else source
        dest["source_address"] = m[1]
        dest["transport_address"] = m[2]
    elif m := re.fullmatch(r"Hello interval: (\d+) sec \(due in ([^)]+)\)", line):
        source.update(hello_interval_seconds=int(m[1]), hello_due_in=m[2])
    elif m := re.fullmatch(r"Quick-start: (.+)", line):
        source["quick_start"] = m[1]
    elif line.startswith(("Source address: ", "Hello interval: ")):
        raise ValueError("Invalid discovery address or interval")
    elif peer is not None:
        _peer_field(peer, line)
    return peer


def _interface(
    result: Discovery, source: Source, pending: str | None, line: str
) -> None:
    vrf, identifier = parse_vrf(line)
    interfaces = result.setdefault("vrfs", {}).setdefault(vrf, {})
    if not pending or pending in interfaces:
        raise ValueError("Missing or duplicate discovery interface")
    interfaces[pending] = source
    source["vrf_id"] = identifier


def _discovery(output: str) -> Discovery:
    identifiers = re.findall(
        rf"(?m)^[ \t]*Local LDP Identifier: ({IP_ADDRESS}:\d+)\s*$", output
    )
    if len(identifiers) != 1:
        raise ValueError("Expected one local LDP identifier")
    result = Discovery(local_ldp_id=identifiers[0])
    if any(line.strip() == "Interfaces:" for line in output.splitlines()):
        result["vrfs"] = {}
    return result


def _target(result: Discovery, pending: str | None, line: str) -> Source:
    m = _TARGET.fullmatch(line)
    if not m or pending:
        raise ValueError("Invalid targeted hello")
    targets = result.setdefault("targeted_hellos", {}).setdefault(m[1], {})
    if m[2] in targets:
        raise ValueError("Duplicate targeted hello")
    source = targets[m[2]] = Source(direction=m[4], mode=m[3])
    return source


@register(OS.CISCO_IOSXR, "show mpls ldp afi-all discovery")
@register(
    OS.CISCO_IOSXR,
    rf"show mpls ldp(?: vrf (?P<vrf>\S+))? discovery(?: (?P<ldp>{IP_ADDRESS}))?",
    doc_template="show mpls ldp [vrf <vrf>] discovery [<ldp>]",
)
@register(
    OS.CISCO_IOSXR,
    r"show mpls ldp(?: vrf (?P<vrf>\S+))? discovery detail",
    doc_template="show mpls ldp [vrf <vrf>] discovery detail",
)
class ShowMplsLdpDiscoveryParser(BaseParser[Discovery, "DiscoveryWithNulls"]):
    """Parse mpls ldp discovery output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Discovery:
        """Return structured mpls ldp discovery data."""
        result = _discovery(output)
        source = None
        peer = None
        pending = None
        for raw in output.splitlines():
            line = raw.strip()
            if m := _INTERFACE.fullmatch(line):
                if pending:
                    raise ValueError("Missing discovery VRF")
                pending = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
                source = Source(direction=m[3])
                if m[2]:
                    source["interface_id"] = m[2]
                peer = None
            elif line.startswith("VRF:") and source is not None:
                _interface(result, source, pending, line)
                pending = None
            elif re.match(rf"{IP_ADDRESS}\s+->", line):
                source = _target(result, pending, line)
                peer = None
            elif (
                re.match(rf"{INTERFACE_NAME} (?:\(|:)", line)
                or line.startswith("LDP Id:")
                and source is None
            ):
                raise ValueError("Invalid discovery source")
            elif source is not None:
                peer = _field(source, peer, line)
        if pending:
            raise ValueError("Missing discovery VRF")
        return result
