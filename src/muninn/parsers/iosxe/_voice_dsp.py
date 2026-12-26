"""Shared FLEX voice card banners and DSP channel columns on IOS-XE."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc

from ._cli import NUMBER, PLACEHOLDER
from ._fields import is_placeholder, sparse_row
from ._security import Lines, counters

Slot = Annotated[str, SchemaDoc("Voice card slot and subslot.")]
DspNumber = Annotated[str, SchemaDoc("DSP number on this card.")]
Channel = Annotated[str, SchemaDoc("Channel number on this DSP.")]


class ChannelDetails(TypedDict, total=False):
    """DSP identity and channel packet counters."""

    dsp_type: str
    dspware_version: str
    codec: str
    voice_port: str
    rst: int
    ai: int
    packet_aborts: int
    tx_packets: int
    rx_packets: int


PACKETS = rf"(?:(?P<tx_packets>{NUMBER})/(?P<rx_packets>{NUMBER})|{PLACEHOLDER})"


def channel_rows(lines: Lines, pattern: str, divider: str) -> Iterator[re.Match[str]]:
    """Use the divider gaps to restore blank cells before matching a sparse row."""
    gaps = tuple(
        match.start() - 1 for match in re.finditer("=+", divider) if match.start()
    )
    while lines.rows:
        line = lines.next_line
        row = re.fullmatch(pattern, line) or re.fullmatch(
            pattern, sparse_row(line, gaps)
        )
        if not row:
            break
        lines.rows.popleft()
        yield row


def channel_fields(line: str, **values: str | None) -> ChannelDetails:
    """Filter empty cells and read counters shared by both channel tables."""
    fields = {
        key: value
        for key, value in values.items()
        if value and not is_placeholder(value)
    }
    numbers = counters(
        line,
        **{
            key: fields.pop(key)
            for key in ("rst", "ai", "packet_aborts", "tx_packets", "rx_packets")
            if key in fields
        },
    )
    return {**fields, **numbers}


def channel_header(lines: Lines) -> str:
    """Consume the channel headings shared by the summary and each card."""
    lines.expect(r"DSP\s+DSP\s+DSPWARE\s+CURR\s+BOOT\s+PAK\s+TX/RX")
    lines.expect(
        r"TYPE\s+NUM CH CODEC\s+VERSION STATE STATE\s+"
        r"RST AI VOICEPORT TS ABO?RT\s+PACK COUNT"
    )
    return lines.expect(r"[= ]+")[0]


def cards(lines: Lines) -> Iterator[str]:
    """Yield a card slot and check its closing banner after reading channels."""
    channel_header(lines)
    while lines.rows:
        slot = lines.expect(r"-+ FLEX VOICE CARD (\d+/\d+) -+")[1]
        yield slot
        lines.expect(rf"-+ END OF FLEX VOICE CARD {slot} -+")
