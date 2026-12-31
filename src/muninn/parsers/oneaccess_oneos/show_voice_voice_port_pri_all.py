"""Parse OneAccess OneOS 'show voice voice-port pri all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._isdn_lines import LineStatus, line_status
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    blocks,
    insert,
    lines,
    port,
    present,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_voice_port_pri_all import (
        ShowVoiceVoicePortPriAllResultWithNulls,
    )

Counter = Annotated[str, SchemaDoc("Call counter or cause label.")]


class VoicePort(TypedDict):
    """PRI status and directional call statistics."""

    status: NotRequired[LineStatus]
    attached_voip_dial_peer: NotRequired[str]
    voice_communications: NotRequired[int]
    channels_used: NotRequired[list[str]]
    outgoing: NotRequired[dict[Counter, int]]
    incoming: NotRequired[dict[Counter, int]]


class ShowVoiceVoicePortPriAllResult(TypedDict):
    """PRI port state, channels, and call counters."""

    ports: dict[InterfaceName, VoicePort]


_VOICE = {
    r"attached voip dial peer\s+(\S+)": ("attached_voip_dial_peer",),
    r"number of voice communication\s+(\S+)": ("voice_communications",),
}


def _voice_port(rows: list[str]) -> VoicePort:
    entry: dict = {}
    status = []
    counters: dict | None = None
    for row in rows:
        if m := re.fullmatch(rf"(Outgoing|Incoming) calls\s+({COUNT})", row):
            counters = {m[1] + " calls": int(m[2])} if present(m[2]) else {}
            insert(entry, m[1].lower(), counters, row)
        elif counters is not None:
            m = require(rf"(.+?)(?:\t+|\s{{2,}})({COUNT})", row)
            if present(m[2]):
                insert(counters, m[1], int(m[2]), row)
        elif row == "Channel(s) used":
            insert(entry, "channels_used", [], row)
        elif row.startswith(("attached ", "number of ")):
            read_fields(entry, row, _VOICE, {"voice_communications": int})
        else:
            status.append(row)
    if status:
        entry["status"] = line_status(status)
    return cast(VoicePort, entry)


@register(OS.ONEACCESS_ONEOS, "show voice voice-port pri all")
class ShowVoiceVoicePortPriAllParser(
    BaseParser[
        ShowVoiceVoicePortPriAllResult, "ShowVoiceVoicePortPriAllResultWithNulls"
    ]
):
    """Parse 'show voice voice-port pri all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVoiceVoicePortPriAllResult:
        """Read PRI port state, channels, and call counters."""
        result = ShowVoiceVoicePortPriAllResult(ports={})
        for head, rows in blocks(lines(output, cls.command), r"voice port\s+(\d+/\d+)"):
            entry = _voice_port(rows)
            insert(result["ports"], port(head[1]), entry, head[0])
        return result
