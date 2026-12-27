"""Parse unified process traces on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value, number_fields
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_process import (
        ShowLoggingProcessResultWithNulls,
    )

Counter = Annotated[str, SchemaDoc("UTM statistic or level name.")]
Chassis = Annotated[str, SchemaDoc("Chassis number or location.")]


class LogEntry(TypedDict):
    """One timestamped trace record."""

    timestamp: str
    process: str
    instance: str
    module: str
    id: str
    level: str
    message: str


class ChassisActivity(TypedDict):
    """Commands and file collection on one chassis."""

    actions: list[str]
    rp_slot: NotRequired[str]
    location: NotRequired[str]
    errors: NotRequired[list[str]]


class Window(TypedDict, total=False):
    """Time range requested."""

    days: int
    hours: int
    minutes: int
    seconds: int


class Decoder(TypedDict):
    """Unified trace decoder inputs and counters."""

    levels: dict[Counter, int]
    counters: dict[Counter, int]
    first_timestamp: NotRequired[str]
    last_timestamp: NotRequired[str]
    process_filter: NotRequired[str]
    filter_rules: NotRequired[int]
    total_utm: NotRequired[int]
    total_utf: NotRequired[int]
    unique_streams: NotRequired[int]
    utf_streams: NotRequired[int]
    library_init: NotRequired[str]


class ShowLoggingProcessResult(TypedDict):
    """Log request, chassis activity, decoder statistics, and trace records."""

    requested_on: str
    timezone: str
    hostname: str
    model: str
    version: str
    serial_number: str
    md_serial_number: str
    window: NotRequired[Window]
    chassis: dict[Chassis, ChassisActivity]
    decoder: Decoder
    logs: list[LogEntry]


def _chassis(lines: Lines) -> dict[str, ChassisActivity]:
    chassis: dict[str, ChassisActivity] = {}
    while row := lines.take(
        r"(executing cmd on|sending cmd to|Collecting files from) "
        r"chassis:? ([\w-]+)(?:; rp slot: (\d+);\s+location: (\S+))?\s*\.+"
    ):
        activity = chassis.setdefault(row[2], ChassisActivity(actions=[]))
        activity["actions"].append(row[1])
        if row[3]:
            if "rp_slot" in activity:
                raise ValueError(f"Duplicate chassis location: {row[0]}")
            activity["rp_slot"] = row[3]
            activity["location"] = row[4]
        if error := lines.take("cp: .+"):
            activity.setdefault("errors", []).append(error[0])
    return chassis


def _header(lines: Lines) -> ShowLoggingProcessResult:
    header = lines.expect(
        r"Logging display requested on (.+?) \((\S+)\) for Hostname: "
        r"\[(.+?)\], Model: \[(.+?)\], Version: \[(.+?)\],"
        r" SN: \[(.+?)\], MD_SN: \[(.+?)\]"
    )
    window = lines.take(
        rf"Displaying logs from the last {NUMBER} days, {NUMBER} hours, "
        rf"{NUMBER} minutes, {NUMBER} seconds"
    )
    result = ShowLoggingProcessResult(
        requested_on=header[1],
        timezone=header[2],
        hostname=header[3],
        model=header[4],
        version=header[5],
        serial_number=header[6],
        md_serial_number=header[7],
        chassis=_chassis(lines),
        decoder=Decoder(levels={}, counters={}),
        logs=[],
    )
    if window:
        result["window"] = cast(
            Window, number_fields(window, "days", "hours", "minutes", "seconds")
        )
    return result


def _counters(decoder: Decoder, row: re.Match[str]) -> None:
    counters = decoder["levels"] if row[1] else decoder["counters"]
    names = row[2].split(" / ")
    values = row[3].split(" / ")
    if len(names) != len(values):
        raise ValueError(f"Misaligned UTM counters: {row[0]}")
    for name, value in zip(names, values, strict=True):
        if (count := counter_value(value, row[0])) is not None:
            add(counters, name, count, row[0])


_LABELS = {
    "First UTM TimeStamp": "first_timestamp",
    "Last UTM TimeStamp": "last_timestamp",
    "MRST Filter Rules": "filter_rules",
    "UTM Process Filter": "process_filter",
    "Total UTM To Process": "total_utm",
    "Total UTF To Process": "total_utf",
    "Num of Unique Streams": "unique_streams",
    "Unified Decoder Library Init": "library_init",
}


def _decoder_field(decoder: Decoder, line: str) -> None:
    if streams := re.fullmatch(r"Found (\S+) UTF Streams", line):
        key, value = "utf_streams", streams[1]
    elif item := re.fullmatch(r"(.+?)\s+\.+ (.+)", line):
        key, value = _LABELS.get(item[1], ""), item[2]
    else:
        raise ValueError(f"Unknown decoder line: {line}")
    if not key or key in decoder:
        raise ValueError(f"Unexpected decoder statistic: {line}")
    if not is_reported(value):
        return
    fields = cast(dict[str, object], decoder)
    if key in {"first_timestamp", "last_timestamp", "process_filter", "library_init"}:
        fields[key] = value
    elif value.isdecimal():
        fields[key] = int(value)
    else:
        raise ValueError(f"Invalid decoder count: {line}")


def _log(lines: Lines, row: re.Match[str]) -> LogEntry:
    entry = LogEntry(
        timestamp=row[1],
        process=row[2],
        instance=row[3],
        module=row[4],
        id=row[5],
        level=row[6],
        message=row[7],
    )
    while continuation := lines.take(r"% .+"):
        entry["message"] += "\n" + continuation[0]
    return entry


_RECORD = (
    r"(\d+/\d+/\d+ [\d:.]+) \{([^}]+)\}\{([^}]+)\}: "
    r"\[([^\]]+)\] \[(\d+)\]: \(([^)]+)\): (.+)"
)
_BANNER = (
    r"=+|-+ Decoder (?:Input|Output) Information -+|"
    r"=+ Unified Trace Decoder Information/Statistics =+"
)


@register(
    OS.CISCO_IOSXE, "show logging process fed internal start last clear switch active"
)
@register(OS.CISCO_IOSXE, "show logging process ios module pki level notice")
@register(
    OS.CISCO_IOSXE,
    r"show logging process smd (?P<switch>[^\s|]+) (?P<mode>[^\s|]+) reverse",
    doc_template="show logging process smd <switch> <mode> reverse",
)
@register(OS.CISCO_IOSXE, "show logging process smd reverse")
class ShowLoggingProcessParser(
    BaseParser[ShowLoggingProcessResult, "ShowLoggingProcessResultWithNulls"]
):
    """Parse unified process traces on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowLoggingProcessResult:
        """Read unified trace output in forward or reverse order."""
        lines = Lines(
            output,
            r"show logging process (?:smd(?: \S+ \S+)? reverse|"
            r"ios module pki level notice|fed internal start last clear switch active)",
        )
        result = _header(lines)
        while lines.rows:
            if lines.take(_BANNER):
                continue
            if record := lines.take(_RECORD):
                result["logs"].append(_log(lines, record))
            elif counters := lines.take(r"UTM (Level )?\[(.+)\] \.+ (.+)"):
                _counters(result["decoder"], counters)
            else:
                _decoder_field(result["decoder"], lines.rows.popleft())
        if not result["decoder"]["counters"]:
            raise ValueError("Missing decoder statistics")
        return result
