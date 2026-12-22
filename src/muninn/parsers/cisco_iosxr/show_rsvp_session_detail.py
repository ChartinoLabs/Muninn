"""Parse IOS-XR show rsvp session detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import IP_ADDRESS, IP_PREFIX

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rsvp_session_detail import (
        ShowRsvpSessionDetailResultWithNulls,
    )

LspId = Annotated[str, SchemaDoc("LSP ID.")]
SessionType = Annotated[str, SchemaDoc("RSVP session type.")]
Destination = Annotated[str, SchemaDoc("Destination IP address.")]
TunnelId = Annotated[str, SchemaDoc("Tunnel ID.")]
ExtendedTunnelId = Annotated[str, SchemaDoc("Extended tunnel ID.")]


class FlowSpec(TypedDict):
    """Traffic or reservation parameters."""

    average_rate: str
    burst: str
    peak_rate: str


class Label(TypedDict):
    """Interface and MPLS label."""

    interface: str
    label: int


class Info(TypedDict, total=False):
    """Path or reservation information in route order."""

    in_label: Label
    out_label: Label
    frr_out_label: Label
    incoming_address: str
    explicit_route: list[str]
    record_route: list[str]
    tspec: FlowSpec
    fspec: FlowSpec


class Lsp(TypedDict, total=False):
    """One LSP in the session."""

    tunnel_name: str
    path: Info
    reservation: Info


class Session(TypedDict, total=False):
    """State counts and LSPs."""

    psbs: int
    rsbs: int
    requests: int
    lsps: dict[LspId, Lsp]


Sessions = dict[
    SessionType, dict[Destination, dict[TunnelId, dict[ExtendedTunnelId, Session]]]
]


def _label(info: Info, line: str) -> None:
    kind, _, data = line.partition(":")
    data = data.strip()
    if not data or data == "No intf, No label":
        return
    interface, value = data.split(", ")
    label = Label(
        interface=canonical_interface_name(interface, os=OS.CISCO_IOSXR),
        label=int(value),
    )
    if kind == "InLabel":
        info["in_label"] = label
    elif kind == "OutLabel":
        info["out_label"] = label
    else:
        info["frr_out_label"] = label


def _route(info: Info, line: str) -> None:
    if line == "Explicit Route:":
        info["explicit_route"] = []
    elif line == "Record Route:":
        info["record_route"] = []
    elif "explicit_route" in info and re.fullmatch(rf"\S+, {IP_PREFIX}", line):
        info["explicit_route"].append(line)
    elif "record_route" in info and re.fullmatch(r"\S+ \S+, flags \S+", line):
        info["record_route"].append(line)
    elif ("explicit_route" in info and re.match(rf"\S+, {IP_ADDRESS}", line)) or (
        "record_route" in info and re.match(r"\S+ \S+, flags\b", line)
    ):
        raise ValueError("Invalid RSVP route hop")


def _info(info: Info, line: str) -> None:
    if line.startswith(("InLabel:", "OutLabel:", "FRR OutLabel:")):
        _label(info, line)
    elif m := re.fullmatch(rf"Incoming Address: ({IP_ADDRESS})", line):
        info["incoming_address"] = m[1]
    elif line.startswith(("Tspec: ", "Fspec: ")):
        m = re.fullmatch(
            r".spec: avg rate=([^,]+), burst=([^,]+), peak rate=([^,]+)", line
        )
        if not m:
            raise ValueError("Invalid RSVP flow specification")
        spec = FlowSpec(average_rate=m[1], burst=m[2], peak_rate=m[3])
        if line.startswith("T"):
            info["tspec"] = spec
        else:
            info["fspec"] = spec
    else:
        _route(info, line)


def _session(result: Sessions, line: str) -> Session:
    m = re.fullmatch(
        rf"SESSION: (\S+) Addr: ({IP_ADDRESS}),"
        rf" TunID: (\d+), ExtID: ({IP_ADDRESS})",
        line,
    )
    if not m:
        raise ValueError("Invalid RSVP session")
    sessions = result.setdefault(m[1], {}).setdefault(m[2], {}).setdefault(m[3], {})
    if m[4] in sessions:
        raise ValueError("Duplicate RSVP session")
    sessions[m[4]] = Session()
    return sessions[m[4]]


def _parse_block(session: Session, lines: list[str]) -> None:
    lsp = None
    info = None
    for line in lines:
        if line.startswith("PSBs:"):
            _counts(session, line)
        elif line.startswith("LSPId:"):
            key = line.partition(":")[2].strip()
            if not key.isdigit() or key in session.setdefault("lsps", {}):
                raise ValueError("Invalid or duplicate RSVP LSP")
            lsp = session["lsps"][key] = Lsp()
            info = None
        elif lsp is None:
            continue
        elif m := re.fullmatch(r"Tunnel Name: (.+)", line):
            lsp["tunnel_name"] = m[1]
        elif line == "RSVP Path Info:":
            info = lsp["path"] = Info()
        elif line == "RSVP Resv Info:":
            info = lsp["reservation"] = Info()
        elif info is not None:
            _info(info, line)
    _validate_session(session)


def _validate_session(session: Session) -> None:
    if not session or not all(session.get("lsps", {}).values()):
        raise ValueError("Missing RSVP session data")


def _counts(session: Session, line: str) -> None:
    m = re.fullmatch(r"PSBs: (\d+), RSBs: (\d+), Requests: (\d+)", line)
    if not m:
        raise ValueError("Invalid RSVP counts")
    session.update(psbs=int(m[1]), rsbs=int(m[2]), requests=int(m[3]))


@register(OS.CISCO_IOSXR, "show rsvp session detail")
@register(
    OS.CISCO_IOSXR,
    rf"show rsvp session destination (?P<destination>{IP_ADDRESS})"
    r" detail dst-port (?P<tunnel_id>\d+)",
    doc_template=(
        "show rsvp session destination <destination> detail dst-port <tunnel-id>"
    ),
)
class ShowRsvpSessionDetailParser(
    BaseParser[Sessions, "ShowRsvpSessionDetailResultWithNulls"]
):
    """Parse rsvp session detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Sessions:
        """Return structured rsvp session detail data."""
        result: Sessions = {}
        session = None
        lines: list[str] = []
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("SESSION:"):
                if session is not None:
                    _parse_block(session, lines)
                session = _session(result, line)
                lines = []
            else:
                lines.append(line)
        if session is None:
            raise ValueError("Missing RSVP sessions")
        _parse_block(session, lines)
        return result
