"""Parser for 'show sdwan bfd sessions' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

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
    destination_public_port: int
    encapsulation: str
    detect_multiplier: int
    tx_interval_msec: int
    uptime: str
    transitions: int


class ShowSdwanBfdSessionsResult(TypedDict):
    """Schema for 'show sdwan bfd sessions' parsed output.

    Sessions are keyed by remote system IP, then local (source) TLOC color,
    then remote TLOC color.
    """

    sessions: dict[SystemIp, dict[SourceColor, dict[RemoteColor, BfdSession]]]


_ROW_RE = re.compile(
    rf"^(?P<system_ip>{IPV4_ADDRESS})\s+(?P<site_id>\d+)\s+(?P<state>\S+)\s+"
    r"(?P<source_color>\S+)\s+(?P<remote_color>\S+)\s+(?P<source_ip>\S+)\s+"
    r"(?P<dst_ip>\S+)\s+(?P<dst_port>\d+)\s+(?P<encap>\S+)\s+(?P<multiplier>\d+)\s+"
    r"(?P<tx>\d+)\s+(?P<uptime>\S+)\s+(?P<transitions>\d+)\s*$"
)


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
        for line in output.splitlines():
            match = _ROW_RE.match(line.strip())
            if not match:
                continue
            by_color = sessions.setdefault(match["system_ip"], {}).setdefault(
                match["source_color"], {}
            )
            by_color[match["remote_color"]] = BfdSession(
                site_id=int(match["site_id"]),
                state=match["state"],
                source_ip=match["source_ip"],
                destination_public_ip=match["dst_ip"],
                destination_public_port=int(match["dst_port"]),
                encapsulation=match["encap"],
                detect_multiplier=int(match["multiplier"]),
                tx_interval_msec=int(match["tx"]),
                uptime=match["uptime"],
                transitions=int(match["transitions"]),
            )
        if not sessions:
            msg = "No BFD sessions parsed"
            raise ValueError(msg)
        return ShowSdwanBfdSessionsResult(sessions=sessions)
