"""Parse IOS-XE 'show lisp session' output."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import is_placeholder, sparse_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._lisp_reports import NAME, SCOPE_NAME, Endpoint

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_session import LispResultWithNulls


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
    peers: dict[Endpoint, Session]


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


def _session(line: str, has_rtt: bool, gaps: tuple[int, ...]) -> tuple[str, Session]:
    fields = re.split(r"\s{2,}", line)
    if len(fields) != 5 + int(has_rtt):
        fields = line.split()
    if len(fields) < 5 + int(has_rtt):
        fields = sparse_row(line, gaps).split()
    if len(fields) != 5 + int(has_rtt):
        raise ValueError(f"Invalid LISP session: {line}")
    peer, state, uptime, counts, users, *rtt = fields
    try:
        inbound, outbound = counts.split("/")
        session: Session = {"inbound": int(inbound), "outbound": int(outbound)}
        if not is_placeholder(users):
            session["users"] = int(users)
        if rtt and not is_placeholder(rtt[0]):
            session["rtt_ms"] = int(rtt[0])
    except ValueError as exc:
        raise ValueError(f"Invalid LISP session: {line}") from exc
    placeholders = {"-", "n/a", "none"}
    if state.lower() not in placeholders:
        session["state"] = state
    if uptime.lower() not in placeholders:
        session["up_down"] = uptime
    return peer, session


@register(OS.CISCO_IOSXE, "show lisp session all")
@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{NAME}) session all",
    doc_template="show lisp vrf <vrf> session all",
)
@register(OS.CISCO_IOSXE, "show lisp session established")
@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{NAME}) session established",
    doc_template="show lisp vrf <vrf> session established",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp vrf (?P<vrf>{SCOPE_NAME}) session",
    doc_template="show lisp vrf <vrf> session",
)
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
        gaps: tuple[int, ...] = ()
        lines = iter(output.splitlines())
        for raw in lines:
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
                gaps = tuple(
                    m.start() - 1 for m in re.finditer(r"\S+", line) if m.start()
                )
            elif line and _is_peer(line.split()[0]):
                if table is None:
                    raise ValueError(f"Missing LISP summary: {line}")
                if len(line.split()) == 1 and ":" in line:
                    line += " " + next(lines, "").strip()
                peer, session = _session(line, has_rtt, gaps)
                table["peers"][peer] = session
        if not vrfs:
            raise ValueError("No LISP session summary")
        return {"vrfs": vrfs}
