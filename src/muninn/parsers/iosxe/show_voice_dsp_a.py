"""Parse IOS-XE 'show voice dsp a' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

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
    channel_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_voice_dsp_a import ShowVoiceDspAResultWithNulls


class ActiveChannel(ChannelDetails, total=False):
    """Active voice channel and its associated signaling channel."""

    vox_time_slot: str
    signaling_slot: str
    signaling_dsp_number: str
    signaling_channel: str
    signaling_time_slot: str


class VoiceCard(TypedDict):
    """Active channels by voice DSP number and channel."""

    active_voice_channels: dict[DspNumber, dict[Channel, ActiveChannel]]


class ShowVoiceDspAResult(TypedDict):
    """Active channels on each FLEX voice card."""

    flex_voice_cards: dict[Slot, VoiceCard]


_ROW = (
    rf"(?P<dsp_type>{CELL})\s+(?P<dspware_version>{CELL})\s+(?P<codec>{CELL})\s+"
    rf"(\d+)\s+(\d+)\s+(?P<vox_time_slot>{CELL})\s+(?P<voice_port>{CELL})\s+"
    rf"(?P<signaling_slot>{CELL})\s+(?P<signaling_dsp_number>{CELL})\s+"
    rf"(?P<signaling_channel>{CELL})\s+(?P<signaling_time_slot>{CELL})\s+"
    rf"(?P<rst>{CELL})\s+(?P<ai>{CELL})\s+(?P<packet_aborts>{CELL})\s+"
    rf"{PACKETS}"
)


def _card(lines: Lines) -> VoiceCard:
    lines.expect(r"\*DSP ACTIVE VOICE CHANNELS\*")
    lines.expect(r"DSP\s+DSPWARE\s+VOX DSP\s+SIG DSP\s+PAK\s+TX/RX")
    lines.expect(
        r"TYPE\s+VERSION\s+CODEC\s+NUM CH TS\s+VOICEPORT SLOT\s+"
        r"NUM CH TS\s+RST AI ABRT\s+PACK COUNT"
    )
    divider = lines.expect(r"[= ]+")[0]
    dsps: dict[str, dict[str, ActiveChannel]] = {}
    for row in channel_rows(lines, _ROW, divider):
        entry = channel_fields(row[0], **row.groupdict())
        add(dsps.setdefault(row[4], {}), row[5], cast(ActiveChannel, entry), row[0])
    return VoiceCard(active_voice_channels=dsps)


@register(OS.CISCO_IOSXE, "show voice dsp a")
class ShowVoiceDspAParser(
    BaseParser[ShowVoiceDspAResult, "ShowVoiceDspAResultWithNulls"]
):
    """Parser for 'show voice dsp a' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowVoiceDspAResult:
        """Preserve zero padding on DSP, channel, and time slot identifiers."""
        lines = Lines(output, "show voice dsp a")
        slots: dict[str, VoiceCard] = {}
        for slot in cards(lines):
            add(slots, slot, _card(lines), slot)
        if not slots:
            raise ValueError("Missing voice cards")
        return {"flex_voice_cards": slots}
