"""IOS-XE GKM time-based replay and error history."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gkm_gm_replay import (
        ShowCryptoGkmGmReplayResultWithNulls,
    )

GroupName = Annotated[str, SchemaDoc("GKM group name.")]


class TimebasedReplay(TypedDict, total=False):
    """Replay state or measurements for one group."""

    status: str
    replay_value_seconds: float
    input_packets: int
    output_packets: int
    input_error_packets: int
    output_error_packets: int
    time_sync_error: int
    max_time_delta_seconds: float
    tbar_sample_packets_per_minute: int
    tbar_errors_detected: bool


class ShowCryptoGkmGmReplayResult(TypedDict):
    """Group member anti-replay reports."""

    groups: dict[GroupName, TimebasedReplay]


def _seconds(value: str, row: str) -> float:
    if not re.fullmatch(r"\d+(?:\.\d+)?", value):
        raise ValueError(f"Invalid replay time: {row}")
    return float(value)


def _replay(lines: Lines) -> TimebasedReplay:
    lines.expect("Timebased Replay:")
    state = lines.take(r"is (.+)")
    data: dict[str, float | int] = {}
    if row := lines.take(r"Replay Value\s*:\s*(.*?)(?:\s*secs)?"):
        if not is_placeholder(row[1]):
            data["replay_value_seconds"] = _seconds(row[1], row[0])
    for label in ("Packets", "Error Packets"):
        if row := lines.take(rf"Input {label}\s*:\s*(.*?)\s+Output {label}\s*:\s*(.*)"):
            for direction, value in (("input", row[1]), ("output", row[2])):
                if (count := counter_value(value, row[0])) is not None:
                    data[f"{direction}_{label.lower().replace(' ', '_')}"] = count
    replay = cast(TimebasedReplay, data)
    if state and not is_placeholder(state[1]):
        replay["status"] = state[1]
    _errors(lines, replay)
    if not replay and not state:
        raise ValueError(f"Missing replay data: {lines.next_line}")
    return replay


def _errors(lines: Lines, replay: TimebasedReplay) -> None:
    if row := lines.take(
        r"Time Sync Error\s*:\s*(.*?)\s+Max time delta\s*:\s*(.*?)(?:\s*secs)?"
    ):
        if (errors := counter_value(row[1], row[0])) is not None:
            replay["time_sync_error"] = errors
        if not is_placeholder(row[2]):
            replay["max_time_delta_seconds"] = _seconds(row[2], row[0])
    if history := lines.take(r"TBAR Error History \(sampled at (.+)pak/min\):"):
        if (rate := counter_value(history[1], history[0])) is not None:
            replay["tbar_sample_packets_per_minute"] = rate
        lines.expect("No TBAR errors detected")
        replay["tbar_errors_detected"] = False


@register(OS.CISCO_IOSXE, "show crypto gkm gm replay")
class ShowCryptoGkmGmReplayParser(
    BaseParser[ShowCryptoGkmGmReplayResult, "ShowCryptoGkmGmReplayResultWithNulls"]
):
    """Parse GKM group member anti-replay information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGkmGmReplayResult:
        """Retain disabled groups alongside groups with counters."""
        lines = Lines(output, cls.command)
        groups: dict[str, TimebasedReplay] = {}
        while lines.rows:
            header = lines.expect(r"Anti-replay Information For Group (\S+):")
            add(groups, header[1], _replay(lines), header[0])
        return {"groups": groups}
