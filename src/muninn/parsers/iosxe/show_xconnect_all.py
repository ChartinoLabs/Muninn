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

Circuit = Annotated[
    str, SchemaDoc("Local attachment circuit, including the DLCI when printed.")
]
Role = Annotated[str, SchemaDoc("Primary (pri) or secondary (sec) role.")]


class Segment(TypedDict):
    """Attachment circuit, MPLS pseudowire or unprovisioned segment."""

    type: str
    state: NotRequired[str]
    description: NotRequired[str]
    interface: NotRequired[str]
    dlci: NotRequired[int]
    vlan: NotRequired[int]
    circuit_id: NotRequired[int]
    encapsulation: NotRequired[str]
    peer: NotRequired[str]
    vc_id: NotRequired[int]


class Xconnect(TypedDict):
    """Overall state and the two segment states."""

    state: NotRequired[str]
    segment_1: Segment
    segment_2: NotRequired[Segment]


class UnkeyedXconnect(Xconnect):
    """Row that names no attachment circuit."""

    role: str


class ShowXconnectAllResult(TypedDict):
    """Cross-connects keyed by local attachment circuit and role."""

    xconnects: dict[Circuit, dict[Role, Xconnect]]
    xconnects_without_circuit: NotRequired[list[UnkeyedXconnect]]


_SEGMENT = (
    rf"(\S+)\s+(?:({INTERFACE_NAME})\(([^)]+)\)|({IPV4_ADDRESS}):(\d+)"
    r"|(Invalid Segment))\s+(\S+)"
)
_ROW = re.compile(rf"(\S+)\s+(\S+)\s+{_SEGMENT}(?:\s+{_SEGMENT})?")


def _segment(groups: Sequence[str | None]) -> Segment:
    kind, circuit, encapsulation, peer, vc_id, text, state = groups
    segment = Segment(type=kind or "")
    if state and state != "--":
        segment["state"] = state
    if text:
        segment["description"] = text
    if peer and vc_id:
        segment["peer"] = peer
        segment["vc_id"] = int(vc_id)
    if circuit and encapsulation:
        interface, _, number = circuit.partition(":")
        segment["encapsulation"] = encapsulation
        segment["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
        if number and "DLCI" in encapsulation:
            segment["dlci"] = int(number)
        elif number and "VLAN" in encapsulation:
            segment["vlan"] = int(number)
        elif number:
            segment["circuit_id"] = int(number)
    return segment


def _xconnect(line: str) -> tuple[str | None, str, Xconnect]:
    """Return the attachment circuit from either segment, the role and the row."""
    match = _ROW.fullmatch(line.strip())
    if not match:
        raise ValueError(f"Invalid xconnect: {line}")
    state, role, *rest = match.groups()
    first, second = rest[:7], rest[7:]
    entry = Xconnect(segment_1=_segment(first))
    if state != "--":
        entry["state"] = state
    if second[0]:
        entry["segment_2"] = _segment(second)
    circuit = first[1] or second[1]
    if circuit:
        circuit = canonical_interface_name(circuit, os=OS.CISCO_IOSXE)
    return circuit, role, entry


@register(OS.CISCO_IOSXE, "show xconnect all")
class ShowXconnectAllParser(
    BaseParser[ShowXconnectAllResult, "ShowXconnectAllResultWithNulls"]
):
    """Parse show xconnect all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowXconnectAllResult:
        """Preserve each primary and backup segment pair."""
        connections: dict[str, dict[str, Xconnect]] = {}
        unkeyed: list[UnkeyedXconnect] = []
        divider = re.search(r"(?m)^[-+]{6,} *$", output)
        if not divider:
            raise ValueError("Missing xconnect table")
        table = output[divider.end() :]
        for line in table.splitlines():
            if not line.strip():
                continue
            circuit, role, entry = _xconnect(line)
            if not circuit:
                unkeyed.append(UnkeyedXconnect(role=role, **entry))
                continue
            roles = connections.setdefault(circuit, {})
            if role in roles:
                raise ValueError(f"Duplicate xconnect: {line}")
            roles[role] = entry
        if not connections and not unkeyed:
            raise ValueError("No xconnects found")
        result = ShowXconnectAllResult(xconnects=connections)
        if unkeyed:
            result["xconnects_without_circuit"] = unkeyed
        return result
