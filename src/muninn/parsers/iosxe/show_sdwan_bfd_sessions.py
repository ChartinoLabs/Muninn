"""Parser for 'show sdwan bfd sessions' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fhs import NUMBER
from ._fields import CELL
from ._sdwan import insert
from ._sdwan_tables import cells, missing

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_bfd_sessions import (
        ShowSdwanBfdSessionsResultWithNulls,
    )

SystemIp = Annotated[str, SchemaDoc("Remote system IP address.")]
SourceColor = Annotated[str, SchemaDoc("Source TLOC color.")]
RemoteColor = Annotated[str, SchemaDoc("Remote TLOC color.")]
Encapsulation = Annotated[str, SchemaDoc("TLOC encapsulation.")]


class BfdSession(TypedDict):
    """Schema for one BFD session to a remote TLOC."""

    site_id: int
    state: str
    source_ip: str
    destination_public_ip: str
    destination_public_port: NotRequired[int]
    encapsulation: str
    detect_multiplier: NotRequired[int]
    tx_interval_msec: NotRequired[int]
    uptime: NotRequired[str]
    transitions: NotRequired[int]


class ShowSdwanBfdSessionsResult(TypedDict):
    """Sessions by remote system IP, source color, remote color, and encapsulation."""

    sessions: dict[
        SystemIp, dict[SourceColor, dict[RemoteColor, dict[Encapsulation, BfdSession]]]
    ]


# The transport addresses still identify a row with a damaged system or site ID.
_ROW_START = re.compile(
    rf"{IPV4_ADDRESS}\s+\d+(?:\s+\S+){{3,4}}\s+{IPV4_ADDRESS}(?:\s|$)|"
    rf"(?:\S+\s+){{4,5}}{IPV4_ADDRESS}\s+{IPV4_ADDRESS}(?:\s|$)"
)
_ROW_RE = re.compile(
    rf"^(?P<system_ip>{IPV4_ADDRESS})\s+(?P<site_id>\d+)\s+(?P<state>\S+)\s+"
    r"(?P<source_color>\S+)\s+(?P<remote_color>\S+)\s+(?P<source_ip>\S+)\s+"
    rf"(?P<dst_ip>\S+)\s+(?P<dst_port>{NUMBER})\s+(?P<encap>\S+)\s+"
    rf"(?P<multiplier>{NUMBER})\s+"
    rf"(?P<tx>{NUMBER})\s+(?P<uptime>{CELL})(?:\s+(?P<transitions>{NUMBER}))?\s*$"
)


def _session_row(line: str, heading: str) -> re.Match[str] | None:
    if match := _ROW_RE.match(line):
        return match
    if not _ROW_START.match(line):
        return None
    if heading:
        values = cells(line, heading)
        if len(values) == 13 and all(values[:7]) and values[8]:
            if match := _ROW_RE.match(" ".join(value or "-" for value in values)):
                return match
    raise ValueError(f"Invalid BFD session: {line}")


def _session(match: re.Match[str]) -> BfdSession:
    session = BfdSession(
        site_id=int(match["site_id"]),
        state=match["state"],
        source_ip=match["source_ip"],
        destination_public_ip=match["dst_ip"],
        encapsulation=match["encap"],
    )
    uptime, transitions = match["uptime"], match["transitions"]
    if transitions is None and uptime.isdecimal():
        transitions, uptime = uptime, None
    for key, field in (
        ("destination_public_port", "dst_port"),
        ("detect_multiplier", "multiplier"),
        ("tx_interval_msec", "tx"),
    ):
        if not missing(match[field]):
            session[key] = int(match[field])
    if not missing(transitions):
        session["transitions"] = int(transitions)
    if uptime is not None and not missing(uptime):
        session["uptime"] = uptime
    return session


@register(OS.CISCO_VIPTELA, "show bfd sessions")
@register(OS.CISCO_IOSXE, "show sdwan bfd sessions")
class ShowSdwanBfdSessionsParser(
    BaseParser[ShowSdwanBfdSessionsResult, "ShowSdwanBfdSessionsResultWithNulls"]
):
    """Parser for 'show sdwan bfd sessions' command.

    Example output:
        SYSTEM IP  SITE ID  STATE  COLOR    COLOR    SOURCE IP   IP  ...
        1.1.1.12   2        up     default  default  10.10.0.21  10.10.0.22  ...
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanBfdSessionsResult:
        """Parse 'show sdwan bfd sessions' output."""
        result = ShowSdwanBfdSessionsResult(sessions={})
        heading = ""
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("SYSTEM IP ") and "TRANSITIONS" in line:
                heading = line
            match = _session_row(line, heading)
            if not match:
                continue
            sources = result["sessions"].setdefault(match["system_ip"], {})
            remotes = sources.setdefault(match["source_color"], {})
            sessions = remotes.setdefault(match["remote_color"], {})
            insert(sessions, match["encap"], _session(match), line)
        if not result["sessions"]:
            raise ValueError("No BFD sessions parsed")
        return result
