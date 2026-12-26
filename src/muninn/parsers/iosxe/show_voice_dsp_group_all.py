"""Parse IOS-XE 'show voice dsp group all' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder, read_fields
from ._security import NUMBER, Lines
from ._voice_dsp import DspNumber, Slot

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_voice_dsp_group_all import (
        ShowVoiceDspGroupAllResultWithNulls,
    )


GroupName = Annotated[str, SchemaDoc("DSP group name.")]


class Group(TypedDict, total=False):
    """Credits and allocated channels for one group."""

    complexity: str
    shared_credits: int
    reserved_credits: int
    signaling_channels_allocated: int
    voice_channels_allocated: int
    credits_used_rounded_up: int


class Dsp(TypedDict, total=False):
    """DSP state, capacity, credit pools, and group allocations."""

    state: str
    firmware: str
    max_signal_channels: int
    max_voice_channels: int
    max_credits: int
    voice_credits: int
    video_credits: int
    signaling_channels_allocated: int
    transcoding_channels_allocated: int
    groups: dict[GroupName, Group]
    slot: str
    device_index: int
    dsp_type: str


class VoiceSlot(TypedDict):
    """DSPs at one slot location."""

    slot_id: NotRequired[str]
    dsps: dict[DspNumber, Dsp]


class ShowVoiceDspGroupAllResult(TypedDict):
    """DSP groups by slot and DSP number."""

    slots: dict[Slot, VoiceSlot]


_DSP_FIELDS = {
    "State": "state",
    "firmware": "firmware",
    "Max credits": "max_credits",
    "Voice credits": "voice_credits",
    "Video credits": "video_credits",
    "num_of_sig_chnls_allocated": "signaling_channels_allocated",
    "Transcoding channels allocated": "transcoding_channels_allocated",
    "Slot": "slot",
    "Device idx": "device_index",
    "Dsp Type": "dsp_type",
}
_GROUP_FIELDS = {
    "Shared credits": "shared_credits",
    "reserved credits": "reserved_credits",
    "Signaling channels allocated": "signaling_channels_allocated",
    "Voice channels allocated": "voice_channels_allocated",
    "Credits used (rounded-up)": "credits_used_rounded_up",
}


def _group(lines: Lines, complexity: str) -> Group:
    fields = []
    while lines.next_line.partition(":")[0] in _GROUP_FIELDS:
        fields.extend(lines.rows.popleft().split(", "))
    group = cast(
        Group,
        read_fields(fields, _GROUP_FIELDS, set(_GROUP_FIELDS.values()), strict=True),
    )
    if not is_placeholder(complexity):
        group["complexity"] = complexity
    return group


def _dsp(lines: Lines) -> Dsp:
    fields = []
    if state := lines.take(r"State: .+"):
        fields.extend(state[0].split(", "))
    maximum = lines.take(rf"Max signal/voice channel: {NUMBER}/{NUMBER}")
    while lines.next_line.partition(":")[0] in _DSP_FIELDS:
        fields.extend(lines.rows.popleft().split(", "))
    groups: dict[str, Group] = {}
    while row := lines.take(r"Group: (.+?), complexity: (.+)"):
        add(groups, row[1], _group(lines, row[2]), row[0])
    while lines.next_line.partition(":")[0] in _DSP_FIELDS:
        fields.extend(lines.rows.popleft().split(", "))
    numbers = set(_DSP_FIELDS.values()) - {"state", "firmware", "slot", "dsp_type"}
    entry = cast(Dsp, read_fields(fields, _DSP_FIELDS, numbers, strict=True))
    if maximum and maximum[1]:
        entry["max_signal_channels"] = int(maximum[1])
    if maximum and maximum[2]:
        entry["max_voice_channels"] = int(maximum[2])
    if groups:
        entry["groups"] = groups
    if not entry:
        raise ValueError(f"Missing DSP details: {lines.next_line}")
    return entry


@register(OS.CISCO_IOSXE, "show voice dsp group all")
class ShowVoiceDspGroupAllParser(
    BaseParser[ShowVoiceDspGroupAllResult, "ShowVoiceDspGroupAllResultWithNulls"]
):
    """Parser for 'show voice dsp group all' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowVoiceDspGroupAllResult:
        """Read each slot and its DSPs."""
        lines = Lines(output, "show voice dsp group all")
        slots: dict[str, VoiceSlot] = {}
        while lines.rows:
            row = lines.expect(rf"DSP groups on slot (\d+/\d+) slot id {NUMBER}")
            slot = VoiceSlot(dsps={})
            if row[2]:
                slot["slot_id"] = row[2]
            add(slots, row[1], slot, row[0])
            while dsp := lines.take(r"dsp (\d+):"):
                add(slot["dsps"], dsp[1], _dsp(lines), dsp[0])
            if not slot["dsps"]:
                raise ValueError(f"Missing DSP before: {lines.next_line}")
        if not slots:
            raise ValueError("Missing voice slots")
        return {"slots": slots}
