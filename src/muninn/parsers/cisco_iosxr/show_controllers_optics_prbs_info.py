"""Parse IOS-XR show controllers optics <port> prbs-info."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, placeholder, without_prompt
from ._optics import LaneNumber, aligned_cells

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_prbs_info import (
        ShowControllersOpticsPrbsInfoResultWithNulls,
    )


class EventTime(TypedDict, total=False):
    """PRBS event time and elapsed time as printed."""

    timestamp: str
    elapsed_seconds: int


class Lane(TypedDict, total=False):
    """Measurements and lock statistics for one PRBS lane."""

    snr_dbm: float
    max_snr_dbm: float
    error_count: int
    total_bits: int
    ber: float
    max_ber: float
    lock_status: str
    lost_count: int
    found_count: int
    lock_time_seconds: int
    lock_lost_timestamp: str


class ShowControllersOpticsPrbsInfoResult(TypedDict, total=False):
    """PRBS test configuration, timing, and per-lane statistics."""

    test: str
    mode: str
    pattern: str
    status: str
    direction: str
    configured_time: EventTime
    first_lock_established_time: EventTime
    counter_last_updated_time: EventTime
    lanes: dict[LaneNumber, Lane]


_MEASUREMENTS = "Lane SNR(dBm) MaxSNR(dBm) ErrorCount TotalBits BER MaxBER"
_LOCK = "Lane LockStatus LostCount FoundCount LockTime(secs) LockLostTimestamp"


def _detail(result: ShowControllersOpticsPrbsInfoResult, line: str) -> None:
    match = re.fullmatch(r"PRBS (.+?)\s*:\s*(.+)", line)
    if not match:
        raise ValueError(f"Invalid PRBS detail: {line}")
    field = match[1].lower().replace(" ", "_")
    if (
        field not in ShowControllersOpticsPrbsInfoResult.__annotations__
        or field == "lanes"
    ):
        raise ValueError(f"Unknown PRBS detail: {line}")
    check_new(result, field, line)
    if placeholder(match[2]):
        return
    fields = cast(dict[str, object], result)
    if field.endswith("_time"):
        time = re.fullmatch(r"(.+?) \((\S+) seconds? elapsed\)", match[2])
        if not time:
            raise ValueError(f"Invalid PRBS time: {line}")
        event: EventTime = {}
        if not placeholder(time[1]):
            event["timestamp"] = time[1]
        if not placeholder(time[2]):
            if not time[2].isdigit():
                raise ValueError(f"Invalid PRBS time: {line}")
            event["elapsed_seconds"] = int(time[2])
        if event:
            fields[field] = event
    else:
        fields[field] = match[2]


def _lock_columns(line: str, header: str) -> list[str]:
    stamp = re.search(r"\s+(\d+\s+\w+\s+\d+:\d+:\d+)$", line)
    values = line[: stamp.start()] if stamp else line
    columns = values.split()
    if len(columns) < 5:
        columns = aligned_cells(values, header.partition("LockLostTimestamp")[0])
    if stamp:
        columns.append(stamp[1])
    elif len(columns) == 6 and not placeholder(columns[-1]):
        raise ValueError(f"Invalid PRBS lock timestamp: {line}")
    return columns


def _lane(line: str, header: str, lanes: dict[str, Lane], seen: set[str]) -> None:
    if " ".join(header.split()) == _MEASUREMENTS:
        columns = aligned_cells(line, header)
        fields = (
            ("snr_dbm", float),
            ("max_snr_dbm", float),
            ("error_count", int),
            ("total_bits", int),
            ("ber", float),
            ("max_ber", float),
        )
    else:
        columns = _lock_columns(line, header)
        fields = (
            ("lock_status", str),
            ("lost_count", int),
            ("found_count", int),
            ("lock_time_seconds", int),
            ("lock_lost_timestamp", str),
        )
        if len(columns) == 5:
            fields = fields[:-1]
    if (
        len(columns) != len(fields) + 1
        or not columns[0].isdigit()
        or not any(columns[1:])
    ):
        raise ValueError(f"Invalid PRBS lane: {line}")
    number = columns[0]
    if number in seen:
        raise ValueError(f"Duplicate PRBS lane: {line}")
    seen.add(number)
    entry = cast(dict[str, object], lanes.setdefault(number, {}))
    for (key, convert), value in zip(fields, columns[1:], strict=True):
        if value and not placeholder(value):
            try:
                entry[key] = convert(value)
            except ValueError as exc:
                raise ValueError(f"Invalid PRBS lane: {line}") from exc


@register(
    OS.CISCO_IOSXR,
    r"show controllers optics (?P<port>\d+(?:/\d+)+) prbs-info",
    doc_template="show controllers optics <port> prbs-info",
)
class ShowControllersOpticsPrbsInfoParser(
    BaseParser[
        ShowControllersOpticsPrbsInfoResult,
        "ShowControllersOpticsPrbsInfoResultWithNulls",
    ]
):
    """Parse show controllers optics <port> prbs-info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsPrbsInfoResult:
        """Read show controllers optics prbs-info output."""
        lines = Lines(without_prompt(output))
        lines.require("-+PRBS Details-+")
        result: ShowControllersOpticsPrbsInfoResult = {}
        header = ""
        tables: dict[str, set[str]] = {}
        while lines.line:
            line = lines.require(".+")[0]
            normalized = " ".join(line.split())
            if normalized in {_MEASUREMENTS, _LOCK}:
                check_new(tables, normalized, line)
                header = line
                tables[normalized] = set()
            elif header:
                _lane(
                    line,
                    header,
                    result.setdefault("lanes", {}),
                    tables[" ".join(header.split())],
                )
            else:
                _detail(result, line)
        if not result or any(not rows for rows in tables.values()):
            raise ValueError("Missing PRBS data")
        return result
