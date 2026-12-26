"""Parse show sdwan bfd sessions table on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._sdwan_tables import cells
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.parsers.iosxe.show_sdwan_bfd_sessions import (
    RemoteColor,
    SourceColor,
    SystemIp,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_bfd_sessions_table import (
        ShowSdwanBfdSessionsTableResultWithNulls,
    )


class BfdSession(TypedDict):
    """BFD parameters and counters for one pair of colors."""

    source_ip: str
    destination_ip: str
    protocol: str
    source_port: NotRequired[int]
    destination_port: NotRequired[int]
    site_id: NotRequired[int]
    state: str
    detect_multiplier: NotRequired[int]
    tx_interval: NotRequired[int]
    uptime: NotRequired[str]
    transitions: NotRequired[int]


class ShowSdwanBfdSessionsTableResult(TypedDict):
    """Sessions by remote system IP, local color, and remote color."""

    sessions: dict[SystemIp, dict[SourceColor, dict[RemoteColor, BfdSession]]]


_ROW = (
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+(\S+)\s+{NUMBER}\s+{NUMBER}\s+"
    rf"({IPV4_ADDRESS})\s+{NUMBER}\s+(\S+)\s+(\S+)\s+(\S+)\s+"
    rf"{NUMBER}\s+{NUMBER}\s+((?i:not set)|\S+)\s+{NUMBER}"
)


def _session(row: re.Match[str]) -> BfdSession:
    entry = BfdSession(
        source_ip=row[1],
        destination_ip=row[2],
        protocol=row[3],
        state=row[10],
    )
    if row[7]:
        entry["site_id"] = int(row[7])
    if row[4]:
        entry["source_port"] = int(row[4])
    if row[5]:
        entry["destination_port"] = int(row[5])
    if row[11]:
        entry["detect_multiplier"] = int(row[11])
    if row[12]:
        entry["tx_interval"] = int(row[12])
    if is_reported(row[13]) and row[13].upper() != "NA":
        entry["uptime"] = row[13]
    if row[14]:
        entry["transitions"] = int(row[14])
    return entry


@register(OS.CISCO_IOSXE, "show sdwan bfd sessions table")
class ShowSdwanBfdSessionsTableParser(
    BaseParser[
        ShowSdwanBfdSessionsTableResult, "ShowSdwanBfdSessionsTableResultWithNulls"
    ]
):
    """Parse show sdwan bfd sessions table on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN, ParserTag.BFD})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanBfdSessionsTableResult:
        """Read both header layouts and omit unavailable session readings."""
        lines = Lines(output, cls.command)
        lines.expect(r"SRC\s+DST\s+SITE\s+(?:LOCAL\s+)?DETECT\s+TX")
        header = lines.expect(
            r"SRC IP\s+DST IP\s+PROTO\s+PORT\s+PORT\s+SYSTEM IP\s+ID\s+"
            r"(?:LOCAL )?COLOR\s+COLOR\s+STATE\s+MULTIPLIER\s+INTERVAL\s+"
            r"UPTIME\s+TRANSITIONS"
        )
        lines.expect("-+")
        sessions: dict[str, dict[str, dict[str, BfdSession]]] = {}
        while lines.rows:
            line = lines.rows.popleft()
            row = re.fullmatch(_ROW, line)
            if not row:
                values = cells(line, header[0])
                if not all(values[i] for i in (0, 1, 2, 5, 7, 8, 9)):
                    raise ValueError(f"Invalid BFD session: {line}")
                row = re.fullmatch(_ROW, " ".join(value or "-" for value in values))
                if not row:
                    raise ValueError(f"Invalid BFD session: {line}")
            colors = sessions.setdefault(row[6], {}).setdefault(row[8], {})
            add(colors, row[9], _session(row), line)
        if not sessions:
            raise ValueError("No BFD sessions")
        return {"sessions": sessions}
