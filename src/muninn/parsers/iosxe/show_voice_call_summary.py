"""Parse IOS-XE 'show voice call summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._evpn import cells
from ._fields import CELL, add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_voice_call_summary import (
        ShowVoiceCallSummaryResultWithNulls,
    )


VoicePort = Annotated[str, SchemaDoc("Voice port including the channel suffix.")]


class Call(TypedDict):
    """Voice port and any reported call details."""

    port: str
    codec: NotRequired[str]
    vad: NotRequired[str]
    vtsp_state: NotRequired[str]
    vpm_state: NotRequired[str]


class ShowVoiceCallSummaryResult(TypedDict):
    """Voice calls by port."""

    ports: dict[VoicePort, Call]


def _columns(row: str) -> tuple[str, str, str, str, str]:
    # VTSP can start one space before its heading on idle ports.
    full = re.fullmatch(rf"(\S+)\s+({CELL})\s+({CELL})\s+(\S.*?)(?:\s{{2,}}(.+))?", row)
    if (
        full
        and full.start(2) < 25
        and full.start(3) < 28
        and full.start(4) < 50
        and (full[5] or len(row) <= 50)
    ):
        return full[1], full[2], full[3], full[4], full[5] or ""
    port, codec, vad, vtsp, vpm = cells(row, [0, 15, 25, 28, 50])
    if " " in port or any(v and not re.fullmatch(CELL, v) for v in (codec, vad)):
        raise ValueError(f"Invalid voice port: {row}")
    return port, codec, vad, vtsp, vpm


@register(OS.CISCO_IOSXE, "show voice call summary")
class ShowVoiceCallSummaryParser(
    BaseParser[ShowVoiceCallSummaryResult, "ShowVoiceCallSummaryResultWithNulls"]
):
    """Parser for 'show voice call summary' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowVoiceCallSummaryResult:
        """Retain idle ports even when all call details are absent."""
        lines = Lines(output, "show voice call summary")
        lines.expect(r"PORT\s+CODEC\s+VAD VTSP STATE\s+VPM STATE")
        lines.expect(r"[= ]+")
        ports: dict[str, Call] = {}
        while lines.rows:
            row = lines.expect(r"\d+/\d+/\d+:\d+\.\d+(?:\s+.*)?")[0]
            port, codec, vad, vtsp, vpm = _columns(row)
            entry = Call(port=port)
            if not is_placeholder(codec):
                entry["codec"] = codec
            if not is_placeholder(vad):
                entry["vad"] = vad
            if not is_placeholder(vtsp):
                entry["vtsp_state"] = vtsp
            if not is_placeholder(vpm):
                entry["vpm_state"] = vpm
            add(ports, port, entry, row)
        if not ports:
            raise ValueError("Missing voice ports")
        return {"ports": ports}
