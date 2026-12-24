"""Parse IOS-XR show rsvp session."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rsvp_session import (
        ShowRsvpSessionResultWithNulls,
    )

SessionType = Annotated[str, SchemaDoc("RSVP session type.")]
Destination = Annotated[str, SchemaDoc("Destination IP address.")]
PortOrTunnel = Annotated[str, SchemaDoc("Destination port number or tunnel ID.")]
ProtocolOrTunnel = Annotated[str, SchemaDoc("Protocol or extended tunnel ID.")]


class Session(TypedDict):
    """State block and request counts for one RSVP SESSION object."""

    psbs: int
    rsbs: int
    requests: int
    has_path: bool
    has_reservation: bool
    has_requests: bool


ShowRsvpSessionResult = dict[
    SessionType, dict[Destination, dict[PortOrTunnel, dict[ProtocolOrTunnel, Session]]]
]


@register(
    OS.CISCO_IOSXR, rf"show rsvp session destination (?P<destination>{IPV4_ADDRESS})"
)
@register(OS.CISCO_IOSXR, "show rsvp session")
class ShowRsvpSessionParser(
    BaseParser[ShowRsvpSessionResult, "ShowRsvpSessionResultWithNulls"]
):
    """Parse RSVP sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowRsvpSessionResult:
        """Return RSVP sessions."""
        result: ShowRsvpSessionResult = {}
        for line in output.splitlines():
            match = re.fullmatch(
                r"(\w+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)", line.strip()
            )
            if not match:
                continue
            kind, dest, port, proto, p, r, q = match.groups()
            sessions = (
                result.setdefault(kind, {}).setdefault(dest, {}).setdefault(port, {})
            )
            if proto in sessions:
                msg = "Duplicate RSVP session tuple"
                raise ValueError(msg)
            sessions[proto] = Session(
                psbs=int(p),
                rsbs=int(r),
                requests=int(q),
                has_path=bool(int(p)),
                has_reservation=bool(int(r)),
                has_requests=bool(int(q)),
            )
        if not result:
            msg = "No RSVP sessions found"
            raise ValueError(msg)
        return result
