"""Parse IOS-XR show rsvp session."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rsvp_session import (
        ShowRsvpSessionResultWithNulls,
    )


class Session(TypedDict):
    """State block and request counts for one RSVP SESSION object."""

    psbs: int
    rsbs: int
    requests: int
    has_path: bool
    has_reservation: bool
    has_requests: bool


ShowRsvpSessionResult = dict[str, dict[str, dict[str, dict[str, Session]]]]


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
