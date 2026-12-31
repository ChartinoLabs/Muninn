"""Parse OneAccess OneOS 'show voice dial-peer voice voip all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    blocks,
    insert,
    lines,
    present,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_dial_peer_voice_voip_all import (
        ShowVoiceDialPeerVoiceVoipAllResultWithNulls,
    )

Counter = Annotated[str, SchemaDoc("Counter or cause label.")]
Section = Annotated[str, SchemaDoc("Direction or statistics heading.")]
Bucket = Annotated[str, SchemaDoc("Frame error rate threshold or total.")]
PeerId = Annotated[str, SchemaDoc("Dial peer identifier.")]


class Statistics(TypedDict):
    """Call or media statistics."""

    bandwidth_used_bps: NotRequired[int]
    cac_bps: NotRequired[int]
    bandwidth_unused_bps: NotRequired[int]
    counters: NotRequired[dict[Counter, int]]


class Peer(TypedDict):
    """VoIP dial peer and call statistics."""

    config_state: NotRequired[str]
    oper_status: NotRequired[str]
    registration_status: NotRequired[str]
    current_protocol: NotRequired[str]
    transport: NotRequired[str]
    last_ok: NotRequired[int]
    user_agent: NotRequired[str]
    bandwidth_used_bps: NotRequired[int]
    cac_bps: NotRequired[int]
    bandwidth_unused_bps: NotRequired[int]
    sip_protocol_mode: NotRequired[str]
    configured_sip_protocol_mode: NotRequired[str]
    current_calls: NotRequired[int]
    statistics: NotRequired[dict[Section, Statistics]]
    frame_error_rate: NotRequired[dict[Bucket, int]]


class ShowVoiceDialPeerVoiceVoipAllResult(TypedDict):
    """VoIP dial peer state, call counters, and frame error rates."""

    dial_peers: dict[PeerId, Peer]


_BANDWIDTH = {
    r"Bandwidth really used/CAC value/unused\s+(\S+) / (\S+)/ (\S+) bps": (
        "bandwidth_used_bps",
        "cac_bps",
        "bandwidth_unused_bps",
    )
}
_PEER = {
    **_BANDWIDTH,
    r"Config state\s+(.+)": ("config_state",),
    r"Operstatus\s+(.+)": ("oper_status",),
    r"Registration status\s+(.+)": ("registration_status",),
    r"Current protocol\s+(\S+)\s+\((.+)\)": ("current_protocol", "transport"),
    r"lastOK\s+(\S+)": ("last_ok",),
    r"User Agent\s+(.+)": ("user_agent",),
    r"Current sip-protocol-mode\s+(\S+)\s+\(config : (.+)\)": (
        "sip_protocol_mode",
        "configured_sip_protocol_mode",
    ),
    r"Current Calls\s+(\S+)": ("current_calls",),
}
_NUMBERS = dict.fromkeys(
    (
        "bandwidth_used_bps",
        "cac_bps",
        "bandwidth_unused_bps",
        "last_ok",
        "current_calls",
    ),
    int,
)
_SECTIONS = (
    "Outgoing Calls",
    "Incoming Calls",
    "Voice & Fax statistics",
    "RTP statistics",
    "Number of calls with frame error rate",
    "Modem passthrough",
    "T38 FAX Calls",
)


def _rates(rows: list[str]) -> dict[str, int]:
    if len(rows) != 2 or not re.fullmatch(r"total(?:\s+[<>=]+[\d.]+%)+", rows[0]):
        raise ValueError(f"Invalid frame error table: {rows}")
    result: dict[str, int] = {}
    if len(rows[0].split()) != len(rows[1].split()):
        raise ValueError(f"Invalid frame error counters: {rows[1]}")
    for name, value in zip(rows[0].split(), rows[1].split(), strict=True):
        if present(value):
            if not value.isdecimal():
                raise ValueError(f"Invalid frame error counters: {rows[1]}")
            insert(result, name, int(value), rows[1])
    return result


def _statistics(rows: list[str]) -> Statistics:
    result: dict = {}
    for row in rows:
        if row.startswith("Bandwidth "):
            read_fields(result, row, _BANDWIDTH, _NUMBERS)
        else:
            m = require(rf"(.+?)(?:\t+|\s{{2,}})({COUNT})", row)
            if present(m[2]):
                insert(result.setdefault("counters", {}), m[1], int(m[2]), row)
    return cast(Statistics, result)


@register(OS.ONEACCESS_ONEOS, "show voice dial-peer voice voip all")
class ShowVoiceDialPeerVoiceVoipAllParser(
    BaseParser[
        ShowVoiceDialPeerVoiceVoipAllResult,
        "ShowVoiceDialPeerVoiceVoipAllResultWithNulls",
    ]
):
    """Parse 'show voice dial-peer voice voip all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVoiceDialPeerVoiceVoipAllResult:
        """Read VoIP dial peer state, call counters, and frame error rates."""
        result = ShowVoiceDialPeerVoiceVoipAllResult(dial_peers={})
        for head, rows in blocks(lines(output, cls.command), r"Dial Peer\s+(\d+)"):
            entry: dict = {}
            while rows and rows[0] not in _SECTIONS:
                read_fields(entry, rows.pop(0), _PEER, _NUMBERS)
            if rows:
                for section, data in blocks(rows, "|".join(map(re.escape, _SECTIONS))):
                    if section[0] == "Number of calls with frame error rate":
                        insert(entry, "frame_error_rate", _rates(data), section[0])
                    else:
                        insert(
                            entry.setdefault("statistics", {}),
                            section[0],
                            _statistics(data),
                            section[0],
                        )
            insert(result["dial_peers"], head[1], cast(Peer, entry), head[0])
        return result
