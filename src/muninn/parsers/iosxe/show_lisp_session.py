"""Parse IOS-XE 'show lisp session' output."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_session import LispResultWithNulls


PeerEndpoint = Annotated[str, SchemaDoc("Peer IP address with an optional port.")]


class Session(TypedDict):
    """LISP peer session."""

    state: NotRequired[str]
    up_down: NotRequired[str]
    inbound: int
    outbound: int
    users: NotRequired[int]
    rtt_ms: NotRequired[int]


class SessionTable(TypedDict):
    """Reported totals and sessions keyed by peer endpoint."""

    total: int
    established: int
    peers: dict[PeerEndpoint, Session]


class LispResult(TypedDict):
    """LISP sessions by VRF."""

    vrfs: dict[VrfName, SessionTable]


_HEADER = re.compile(r"Sessions for VRF (\S+), total: (\d+), established: (\d+)")


def _is_peer(endpoint: str) -> bool:
    if re.fullmatch(rf"{IPV4_ADDRESS}(?::\d+)?", endpoint):
        return True
    if ":" not in endpoint:
        return False
    try:
        IPv6Address(endpoint.split(".")[0])
    except ValueError:
        return False
    return True


def _session(line: str, has_rtt: bool) -> tuple[str, Session]:
    fields = re.split(r"\s{2,}", line)
    if len(fields) != 5 + int(has_rtt):
        fields = line.split()
    peer, state, uptime, counts, users, *rtt = fields
    if len(rtt) != int(has_rtt):
        raise ValueError(f"Invalid LISP session: {line}")
    inbound, outbound = counts.split("/")
    session: Session = {"inbound": int(inbound), "outbound": int(outbound)}
    placeholders = {"-", "n/a", "none"}
    if state.lower() not in placeholders:
        session["state"] = state
    if uptime.lower() not in placeholders:
        session["up_down"] = uptime
    if users.lower() not in placeholders:
        session["users"] = int(users)
    if rtt and rtt[0].lower() not in placeholders:
        session["rtt_ms"] = int(rtt[0])
    return peer, session


@register(OS.CISCO_IOSXE, "show lisp session")
class ShowLispSessionParser(BaseParser[LispResult, "LispResultWithNulls"]):
    """Parse LISP session tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispResult:
        """Preserve endpoint ports and reported totals."""
        vrfs: dict[str, SessionTable] = {}
        table: SessionTable | None = None
        has_rtt = False
        for raw in output.splitlines():
            line = raw.strip()
            if match := _HEADER.fullmatch(line):
                table = {
                    "total": int(match[2]),
                    "established": int(match[3]),
                    "peers": {},
                }
                vrfs[match[1]] = table
            elif line.startswith("Sessions for VRF "):
                raise ValueError(f"Malformed LISP summary: {line}")
            elif line.startswith("Peer ") and "In/Out" in line:
                has_rtt = line.endswith("RTT(ms)")
            elif line and _is_peer(line.split()[0]):
                if table is None:
                    raise ValueError(f"Missing LISP summary: {line}")
                peer, session = _session(line, has_rtt)
                table["peers"][peer] = session
        if not vrfs:
            raise ValueError("No LISP session summary")
        return {"vrfs": vrfs}
