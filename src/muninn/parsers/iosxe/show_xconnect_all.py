"""Parse IOS-XE show xconnect all."""

import re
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
    """Attachment circuit or MPLS pseudowire."""

    type: str
    state: str
    interface: NotRequired[str]
    dlci: NotRequired[int]
    vlan: NotRequired[int]
    circuit_id: NotRequired[int]
    encapsulation: NotRequired[str]
    peer: NotRequired[str]
    vc_id: NotRequired[int]


class Xconnect(TypedDict):
    """Overall state and the two segment states."""

    state: str
    segment_1: Segment
    segment_2: NotRequired[Segment]


class ShowXconnectAllResult(TypedDict):
    """Cross-connects keyed by local attachment circuit and role."""

    xconnects: dict[Circuit, dict[Role, Xconnect]]


_AC = rf"({INTERFACE_NAME})\(([^)]+)\)"
_ROW = re.compile(
    rf"(\S+)\s+(\S+)\s+(\S+)\s+{_AC}\s+(\S+)"
    rf"(?:\s+(\S+)\s+(?:{_AC}|({IPV4_ADDRESS}):(\d+))\s+(\S+))?"
)


def _circuit(kind: str, endpoint: str, encapsulation: str, state: str) -> Segment:
    interface, _, number = endpoint.partition(":")
    segment = Segment(
        type=kind,
        state=state,
        encapsulation=encapsulation,
        interface=canonical_interface_name(interface, os=OS.CISCO_IOSXE),
    )
    if number and "DLCI" in encapsulation:
        segment["dlci"] = int(number)
    elif number and "VLAN" in encapsulation:
        segment["vlan"] = int(number)
    elif number:
        segment["circuit_id"] = int(number)
    return segment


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
        divider = re.search(r"(?m)^[-+]{6,} *$", output)
        if not divider:
            raise ValueError("Missing xconnect table")
        table = output[divider.end() :]
        for line in table.splitlines():
            if not line.strip():
                continue
            match = _ROW.fullmatch(line.strip())
            if not match:
                raise ValueError(f"Invalid xconnect: {line}")
            (
                state,
                role,
                kind,
                local,
                encap,
                s1,
                other,
                remote,
                other_encap,
                peer,
                vc,
                s2,
            ) = match.groups()
            entry = Xconnect(state=state, segment_1=_circuit(kind, local, encap, s1))
            if remote:
                entry["segment_2"] = _circuit(other, remote, other_encap, s2)
            elif peer:
                entry["segment_2"] = Segment(
                    type=other, peer=peer, vc_id=int(vc), state=s2
                )
            roles = connections.setdefault(
                canonical_interface_name(local, os=OS.CISCO_IOSXE), {}
            )
            if role in roles:
                raise ValueError(f"Duplicate xconnect: {line}")
            roles[role] = entry
        if not connections:
            raise ValueError("No xconnects found")
        return {"xconnects": connections}
