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
from ._sdwan import insert
from ._sdwan_tables import missing, table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_bfd_sessions import (
        ShowSdwanBfdSessionsResultWithNulls,
    )

SystemIp = Annotated[str, SchemaDoc("Remote system IP address.")]
SourceColor = Annotated[str, SchemaDoc("Source TLOC color.")]
RemoteColor = Annotated[str, SchemaDoc("Remote TLOC color.")]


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
    """Schema for 'show sdwan bfd sessions' parsed output.

    Sessions are keyed by remote system IP, then local (source) TLOC color,
    then remote TLOC color.
    """

    sessions: dict[SystemIp, dict[SourceColor, dict[RemoteColor, BfdSession]]]


_ROW_RE = re.compile(
    rf"^(?P<system_ip>{IPV4_ADDRESS})\s+(?P<site_id>\d+)\s+(?P<state>\S+)\s+"
    r"(?P<source_color>\S+)\s+(?P<remote_color>\S+)\s+(?P<source_ip>\S+)\s+"
    rf"(?P<dst_ip>\S+)\s+(?P<dst_port>{NUMBER})\s+(?P<encap>\S+)\s+"
    rf"(?P<multiplier>{NUMBER})\s+"
    rf"(?P<tx>{NUMBER})\s+(?P<uptime>\S+)(?:\s+(?P<transitions>{NUMBER}))?\s*$"
)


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
        sessions: dict[str, dict[str, dict[str, BfdSession]]] = {}
        heading = (
            r"SYSTEM IP SITE ID STATE COLOR COLOR SOURCE IP IP PORT ENCAP "
            r"MULTIPLIER INTERVAL\(msec\)? UPTIME TRANSITIONS"
        )
        # IOS-XE also accepts standalone rows and ignores unrelated lines.
        viptela = re.search(r"(?im)^\s*(?:\S*[#>]\s*)?show bfd sessions\s*$", output)
        rows = table_rows(output, heading) if viptela else output.splitlines()
        for line in rows:
            match = _ROW_RE.match(line.strip())
            if not match:
                if viptela:
                    raise ValueError(f"Invalid BFD session: {line}")
                continue
            by_color = sessions.setdefault(match["system_ip"], {}).setdefault(
                match["source_color"], {}
            )
            session = _session(match)
            if viptela:
                insert(by_color, match["remote_color"], session, line)
            else:
                by_color[match["remote_color"]] = session
        if not sessions:
            msg = "No BFD sessions parsed"
            raise ValueError(msg)
        return ShowSdwanBfdSessionsResult(sessions=sessions)
