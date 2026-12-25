"""Parse IOS-XR show ptp platform servo."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, placeholder, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ptp_platform_servo import (
        ShowPtpPlatformServoResultWithNulls,
    )


class Timestamps(TypedDict, total=False):
    """PTP timestamps including all nine fractional digits."""

    t1: str
    t2: str
    t3: str
    t4: str


class Interval(TypedDict, total=False):
    """Keep signed seconds as printed to distinguish negative zero."""

    seconds: str
    nanoseconds: int


class ShowPtpPlatformServoResult(TypedDict, total=False):
    """Servo state, timing samples, and adjustments."""

    servo_status: str
    servo_stat_index: int
    device_status: str
    servo_mode: str
    servo_log_level: int
    phase_alignment_accuracy_ns: int
    sync_timestamp_updated: int
    sync_timestamp_discarded: int
    delay_timestamp_updated: int
    delay_timestamp_discarded: int
    previous_received_timestamp: Timestamps
    last_received_timestamp: Timestamps
    offset_from_master: Interval
    mean_path_delay: Interval
    set_time: int
    step_time: int
    adjust_freq: int
    adjust_freq_time: int
    last_set_time: str
    last_set_time_flag: int
    last_step_time: int
    last_adjust_freq: int


def _property(result: ShowPtpPlatformServoResult, line: str) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    field = "_".join(label.lower().split())
    if field == "phase_alignment_accuracy":
        field += "_ns"
        if value.endswith(" ns"):
            value = value.removesuffix(" ns")
        elif not placeholder(value):
            raise ValueError(f"Invalid phase alignment: {line}")
    kind = ShowPtpPlatformServoResult.__annotations__.get(field)
    if kind not in {str, int} or not value:
        raise ValueError(f"Invalid servo property: {line}")
    check_new(result, field, line)
    if not placeholder(value):
        try:
            cast(dict[str, object], result)[field] = kind(value)
        except ValueError as exc:
            raise ValueError(f"Invalid servo value: {line}") from exc


def _values(
    line: str, names: tuple[str, ...], values: tuple[str, ...]
) -> dict[str, object]:
    """Keep the printed precision and signs of timestamps and interval seconds."""
    fields: dict[str, object] = {}
    for key, value in zip(names, values, strict=True):
        if value is None or placeholder(value):
            continue
        if key in {"t1", "t2", "t3", "t4", "last_set_time"}:
            if not re.fullmatch(r"\d+\.\d+", value):
                raise ValueError(f"Invalid servo timestamp: {line}")
            fields[key] = value
        elif re.fullmatch(r"[+-]?\d+", value):
            fields[key] = value if key == "seconds" else int(value)
        else:
            raise ValueError(f"Invalid servo value: {line}")
    return fields


def _sample(result: ShowPtpPlatformServoResult, line: str) -> None:
    fields = cast(dict[str, object], result)
    if m := re.fullmatch(
        r"(Previous|Last) Received Timestamp T1: (\S+)\s+T2: (\S+)"
        r"\s+T3: (\S+)\s+T4: (\S+)",
        line,
    ):
        field = f"{m[1].lower()}_received_timestamp"
        check_new(result, field, line)
        if timestamps := _values(line, ("t1", "t2", "t3", "t4"), m.groups()[1:]):
            fields[field] = timestamps
    elif m := re.fullmatch(
        r"(Offset from master|Mean path delay)\s*:\s*(\S+) secs, (\S+) nsecs",
        line,
    ):
        field = m[1].lower().replace(" ", "_")
        check_new(result, field, line)
        if interval := _values(line, ("seconds", "nanoseconds"), m.groups()[1:]):
            fields[field] = interval
    elif m := re.fullmatch(
        r"setTime\(\):(\S+)\s+stepTime\(\):(\S+)\s+adjustFreq\(\):(\S+)"
        r"(?:\s+adjustFreqTime\(\):(\S+))?",
        line,
    ):
        keys = ("set_time", "step_time", "adjust_freq", "adjust_freq_time")
        for key in keys:
            check_new(result, key, line)
        fields.update(_values(line, keys, m.groups()))
    elif m := re.fullmatch(
        r"Last setTime:\s*(\S+) flag:(\S+)\s+Last stepTime:([^\s,]+),?"
        r"\s+Last adjustFreq:(\S+)",
        line,
    ):
        keys = (
            "last_set_time",
            "last_set_time_flag",
            "last_step_time",
            "last_adjust_freq",
        )
        for key in keys:
            check_new(result, key, line)
        fields.update(_values(line, keys, m.groups()))
    else:
        _property(result, line)


@register(OS.CISCO_IOSXR, "show ptp platform servo")
class ShowPtpPlatformServoParser(
    BaseParser[ShowPtpPlatformServoResult, "ShowPtpPlatformServoResultWithNulls"]
):
    """Parse show ptp platform servo."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPtpPlatformServoResult:
        """Read show ptp platform servo output."""
        lines = Lines(without_prompt(output))
        status = lines.require(r"Servo status:\s*(.+)")
        result: ShowPtpPlatformServoResult = {}
        _property(result, status[0])
        while lines.line:
            _sample(result, lines.require(".+")[0])
        if not result:
            raise ValueError("No servo data")
        return result
