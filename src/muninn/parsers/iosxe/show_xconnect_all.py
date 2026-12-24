"""Parse IOS-XE show xconnect all."""

import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_xconnect_all import ShowXconnectAllResultWithNulls

LocalEnd = Annotated[
    str,
    SchemaDoc(
        "Attachment circuit including its number, bridge domain such as `bd 300`, "
        "or VFI name."
    ),
]
RemoteEnd = Annotated[
    str,
    SchemaDoc(
        "Pseudowire peer and VC ID separated by a colon, VFI name or other circuit."
    ),
]


class Segment(TypedDict):
    """Attachment circuit, pseudowire, bridge domain, VFI or unprovisioned segment."""

    type: str
    state: NotRequired[str]
    description: NotRequired[str]
    interface: NotRequired[str]
    dlci: NotRequired[int]
    vlan: NotRequired[int]
    circuit_id: NotRequired[int]
    encapsulation: NotRequired[str]
    bridge_domain: NotRequired[int]
    vfi: NotRequired[str]
    peer: NotRequired[str]
    vc_id: NotRequired[int]


class Xconnect(TypedDict):
    """Role, overall state and the two segments in printed order."""

    role: str
    state: NotRequired[str]
    segment_1: Segment
    segment_2: NotRequired[Segment]


class ShowXconnectAllResult(TypedDict):
    """Cross-connects by their two ends, and rows that lack one of them."""

    xconnects: dict[LocalEnd, dict[RemoteEnd, Xconnect]]
    xconnects_without_circuit: NotRequired[list[Xconnect]]


_SEGMENT = (
    rf"(?:(vfi|bd)\s+(\S+)|(\S+)\s+(?:({INTERFACE_NAME})\(([^)]+)\)"
    rf"|({IPV4_ADDRESS}):(\d+)|(Invalid Segment)))\s+(\S+)"
)
_ROW = re.compile(rf"(\S+)\s+(\S+)\s+{_SEGMENT}(?:\s+{_SEGMENT})?")


def _segment(groups: Sequence[str | None]) -> tuple[str, Segment]:
    """Return the name of this end and its fields."""
    named, name, kind, circuit, encapsulation, peer, vc_id, text, state = groups
    segment = Segment(type=named or kind or "")
    if state and state != "--":
        segment["state"] = state
    if name and named == "bd":
        segment["bridge_domain"] = int(name)
        return f"bd {name}", segment
    if name:
        segment["vfi"] = name
        return name, segment
    if peer and vc_id:
        segment["peer"] = peer
        segment["vc_id"] = int(vc_id)
        return f"{peer}:{vc_id}", segment
    if not circuit or not encapsulation:
        segment["description"] = text or ""
        return "", segment
    interface, _, number = circuit.partition(":")
    segment["encapsulation"] = encapsulation
    segment["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if number:
        _circuit_number(segment, encapsulation, int(number))
    return canonical_interface_name(circuit, os=OS.CISCO_IOSXE), segment


def _circuit_number(segment: Segment, encapsulation: str, number: int) -> None:
    if "DLCI" in encapsulation:
        segment["dlci"] = number
    elif "VLAN" in encapsulation:
        segment["vlan"] = number
    else:
        segment["circuit_id"] = number


def _xconnect(line: str) -> tuple[str, str, Xconnect]:
    """Return the local end, the remote end and the row."""
    match = _ROW.fullmatch(line.strip())
    if not match:
        raise ValueError(f"Invalid xconnect: {line}")
    state, role, *rest = match.groups()
    first, segment = _segment(rest[:9])
    entry = Xconnect(role=role, segment_1=segment)
    if state != "--":
        entry["state"] = state
    if not rest[-1]:
        return "", "", entry
    second, other = _segment(rest[9:])
    entry["segment_2"] = other
    # The first kind found is the local end, whichever segment it is in.
    for kind in ("interface", "bridge_domain", "vfi"):
        if kind in segment:
            return first, second, entry
        if kind in other:
            return second, first, entry
    return "", "", entry


@register(OS.CISCO_IOSXE, "show xconnect all")
class ShowXconnectAllParser(
    BaseParser[ShowXconnectAllResult, "ShowXconnectAllResultWithNulls"]
):
    """Parse show xconnect all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowXconnectAllResult:
        """Keep every row, since two rows of a circuit can have the same role."""
        connections: dict[str, dict[str, Xconnect]] = {}
        unkeyed: list[Xconnect] = []
        divider = re.search(r"(?m)^[-+]{6,} *$", output)
        if not divider:
            raise ValueError("Missing xconnect table")
        for line in output[divider.end() :].splitlines():
            if not line.strip():
                continue
            local, remote, entry = _xconnect(line)
            if not local or not remote:
                unkeyed.append(entry)
                continue
            remotes = connections.setdefault(local, {})
            if remote in remotes:
                raise ValueError(f"Duplicate xconnect: {line}")
            remotes[remote] = entry
        if not connections and not unkeyed:
            raise ValueError("No xconnects found")
        result = ShowXconnectAllResult(xconnects=connections)
        if unkeyed:
            result["xconnects_without_circuit"] = unkeyed
        return result
