"""Parse IOS-XE 'show voice dsp' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CELL, add
from ._security import Lines
from ._voice_dsp import (
    PACKETS,
    Channel,
    ChannelDetails,
    DspNumber,
    Slot,
    cards,
    channel_fields,
    channel_header,
    channel_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_voice_dsp import ShowVoiceDspResultWithNulls


class DspChannel(ChannelDetails, total=False):
    """Channel states and voice port time slot."""

    current_state: str
    boot_state: str
    time_slot: str


class VoiceCard(TypedDict):
    """Voice and signaling channels by DSP and channel number."""

    voice_channels: dict[DspNumber, dict[Channel, DspChannel]]
    signaling_channels: NotRequired[dict[DspNumber, dict[Channel, DspChannel]]]


class ShowVoiceDspResult(TypedDict):
    """Channel assignments for each FLEX voice card."""

    flex_voice_cards: dict[Slot, VoiceCard]


_ROW = (
    rf"(?P<dsp_type>{CELL})\s+(\d+)\s+(\d+)\s+(?P<codec>{CELL})\s+"
    rf"(?P<dspware_version>{CELL})\s+(?P<current_state>{CELL})\s+(?P<boot_state>{CELL})\s+"
    rf"(?P<rst>{CELL})\s+(?P<ai>{CELL})\s+(?P<voice_port>{CELL})\s+(?P<time_slot>{CELL})\s+"
    rf"(?P<packet_aborts>{CELL})\s+{PACKETS}"
)


def _channels(lines: Lines) -> dict[str, dict[str, DspChannel]]:
    divider = channel_header(lines)
    dsps: dict[str, dict[str, DspChannel]] = {}
    for row in channel_rows(lines, _ROW, divider):
        entry = channel_fields(row[0], **row.groupdict())
        add(dsps.setdefault(row[2], {}), row[3], cast(DspChannel, entry), row[0])
    return dsps


@register(OS.CISCO_IOSXE, "show voice dsp")
class ShowVoiceDspParser(BaseParser[ShowVoiceDspResult, "ShowVoiceDspResultWithNulls"]):
    """Parser for 'show voice dsp' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowVoiceDspResult:
        """Read both channel tables, including empty ones."""
        lines = Lines(output, "show voice dsp")
        slots: dict[str, VoiceCard] = {}
        for slot in cards(lines):
            lines.expect(r"\*DSP VOICE CHANNELS\*")
            lines.expect(
                r"CURR STATE\s*:\s*\(busy\)inuse\s+\(b-out\)busy out\s+"
                r"\(bpend\)busyout pending"
            )
            lines.expect(
                r"LEGEND\s*:\s*\(bad\)bad\s+\(shut\)shutdown\s+"
                r"\(dpend\)download pending"
            )
            voice = _channels(lines)
            card = VoiceCard(voice_channels=voice)
            if lines.take(r"\*DSP SIGNALING CHANNELS\*"):
                card["signaling_channels"] = _channels(lines)
            add(slots, slot, card, slot)
        if not slots:
            raise ValueError("Missing voice cards")
        return {"flex_voice_cards": slots}
