"""Parse OneAccess OneOS 'show voice voice-port pri all histo' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    PAIR,
    blocks,
    insert,
    lines,
    port,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_voice_port_pri_all_histo import (
        ShowVoiceVoicePortPriAllHistoResultWithNulls,
    )


class History(TypedDict):
    """PRI channel usage and reset time."""

    physical_type: NotRequired[str]
    protocol_descriptor: NotRequired[str]
    attached_voip_dial_peer: NotRequired[str]
    last_reset: NotRequired[str]
    max_channels_used: NotRequired[int]
    channels: NotRequired[int]
    daily_occupancy: NotRequired[list[str]]


class ShowVoiceVoicePortPriAllHistoResult(TypedDict):
    """PRI channel history by port."""

    ports: dict[InterfaceName, History]


_HISTORY = {
    r"physical type\s+(.+)": ("physical_type",),
    r"protocol descriptor\s+(.+)": ("protocol_descriptor",),
    r"attached voip dial peer\s+(\S+)": ("attached_voip_dial_peer",),
    r"date of last reset\s+(.+)": ("last_reset",),
    rf"max channel\(s\) used\s+{PAIR}": ("max_channels_used", "channels"),
}


def _occupancy(rows: list[str]) -> list[str]:
    # The captures show only empty axes. Reject unfamiliar marks rather
    # than interpreting blank chart positions as measured zeros.
    if len(rows) < 3 or rows[0] != "%":
        raise ValueError(f"Invalid occupancy chart: {rows}")
    require(r"(?:\d+\s+)+H\.", rows[-1])
    require(r"0 \+[-+]+", rows[-2])
    for row in rows[1:-2]:
        require(r"\d+\s*\|", row)
    return []


@register(OS.ONEACCESS_ONEOS, "show voice voice-port pri all histo")
class ShowVoiceVoicePortPriAllHistoParser(
    BaseParser[
        ShowVoiceVoicePortPriAllHistoResult,
        "ShowVoiceVoicePortPriAllHistoResultWithNulls",
    ]
):
    """Parse 'show voice voice-port pri all histo'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVoiceVoicePortPriAllHistoResult:
        """Read PRI channel history by port."""
        result = ShowVoiceVoicePortPriAllHistoResult(ports={})
        for head, rows in blocks(lines(output, cls.command), r"voice port\s+(\d+/\d+)"):
            entry: dict = {}
            while rows:
                row = rows.pop(0)
                if row == "daily occupancy of B channels":
                    entry["daily_occupancy"] = _occupancy(rows)
                    break
                if not re.fullmatch(r"date of last reset\s+--/--/----", row):
                    read_fields(
                        entry,
                        row,
                        _HISTORY,
                        {"max_channels_used": int, "channels": int},
                    )
            insert(result["ports"], port(head[1]), cast(History, entry), head[0])
        return result
