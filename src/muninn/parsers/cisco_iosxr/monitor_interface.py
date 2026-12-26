"""Parse IOS-XR monitor interface."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, check_new, placeholder, without_prompt
from ._optics import aligned_cells

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.monitor_interface import (
        MonitorInterfaceResultWithNulls,
    )


MonitorTime = Annotated[str, SchemaDoc("Elapsed monitor time (hours:minutes:seconds).")]


class TrafficStats(TypedDict, total=False):
    """Traffic counters, changes since the last refresh, and current rates."""

    rate_interval_seconds: int
    input_packets: int
    input_packets_delta: int
    output_packets: int
    output_packets_delta: int
    input_pps: int
    output_pps: int
    input_bps: int | str
    output_bps: int | str
    input_kbps: int
    output_kbps: int
    input_percent: int
    output_percent: int
    input_bytes: int | str
    input_bytes_delta: int | str
    output_bytes: int | str
    output_bytes_delta: int | str
    input_total_drops: int | str
    input_total_drops_delta: int | str
    output_total_drops: int | str
    output_total_drops_delta: int | str


class ErrorStats(TypedDict, total=False):
    """Error counters and deltas from the wide or detailed display."""

    input_total: int | str
    input_total_delta: int | str
    input_crc: int | str
    input_crc_delta: int | str
    input_frame: int | str
    input_frame_delta: int | str
    input_overrun: int | str
    input_overrun_delta: int | str
    output_total: int | str
    output_total_delta: int | str
    output_underrun: int | str
    output_underrun_delta: int | str


class MonitoredInterface(TypedDict, total=False):
    """Status and statistics for one monitored interface."""

    statistics_available: bool
    status: str
    line_protocol: str
    encapsulation: str
    traffic: TrafficStats
    errors: ErrorStats


class MonitorSample(TypedDict):
    """One screen refresh, which can end before the first interface."""

    hostname: str
    sys_uptime: str
    protocol: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, MonitoredInterface]]


class MonitorInterfaceResult(TypedDict):
    """Monitor samples keyed by the displayed timer."""

    samples: dict[MonitorTime, MonitorSample]


_NAME = r"[A-Za-z][A-Za-z-]*\s?\d[^\s|]*"
_INTERFACES = rf"monitor interface (?P<interface>{_NAME}(?: {_NAME})*)"
_TIMER = r"(\S+)\s+Monitor Time:\s+(\d+:\d+:\d+)\s+SysUptime:\s+(\d+:\d+:\d+)"
_BYTES = ("input_bytes", "output_bytes")
_DROPS = ("input_total_drops", "output_total_drops")
_ERRORS = (
    "input_total",
    "input_crc",
    "input_frame",
    "input_overrun",
    "output_total",
    "output_underrun",
)
_COLUMNS = "In(bps) Out(bps) InBytes/Delta OutBytes/Delta"
_DROP_COLUMNS = " InDrops/Delta OutDrops/Delta"
_ERROR_COLUMNS = (
    " ErrIn/Delta ErrCRC/Delta ErrFr/Delta ErrOvr/Delta ErrOut/Delta ErrUnd/Delta"
)


def _store(
    stats: dict[str, int | str], key: str, value: str, row: str, *, scaled: bool = False
) -> None:
    """Retain compact values such as 81.2G in their printed units."""
    check_new(stats, key, row)
    if placeholder(value) or value == "NA":
        return
    if value.isdecimal():
        stats[key] = int(value)
    elif scaled and re.fullmatch(r"\d+(?:\.\d+)?[A-Za-z]", value):
        stats[key] = value
    else:
        raise ValueError(row)


def _brief(
    values: str, columns: tuple[str, ...], row: str, heading: str
) -> MonitoredInterface:
    if values == "(statistics not available)":
        return MonitoredInterface(statistics_available=False)
    rates = re.fullmatch(r"(\S+)/\s*(\S+)%\s+(\S+)/\s*(\S+)%(\s+.+)", values)
    if not rates:
        raise ValueError(row)
    pairs = aligned_cells(rates[5], heading)
    traffic: dict[str, int | str] = {}
    errors: dict[str, int | str] = {}
    for direction, bps, percent in (
        ("input", rates[1], rates[2]),
        ("output", rates[3], rates[4]),
    ):
        _store(traffic, direction + "_bps", bps, row, scaled=True)
        _store(traffic, direction + "_percent", percent, row)
    for name, pair in zip(columns, pairs, strict=True):
        target = errors if name in _ERRORS else traffic
        if not pair or placeholder(pair):
            continue
        match = re.fullmatch(r"(N/A|[^/]+)/(.+)", pair)
        if not match:
            raise ValueError(row)
        _store(target, name, match[1], row, scaled=True)
        _store(target, name + "_delta", match[2], row, scaled=True)
    entry = MonitoredInterface(traffic=cast(TrafficStats, traffic))
    if errors:
        entry["errors"] = cast(ErrorStats, errors)
    return entry


def _header(line: str) -> tuple[str, tuple[str, ...]]:
    header = " ".join(line.split())
    if header == "Interface " + _COLUMNS:
        return "first", _BYTES
    if header == "Interface " + _COLUMNS + _DROP_COLUMNS:
        return "first", _BYTES + _DROPS
    if header == _COLUMNS + _DROP_COLUMNS + " Interface":
        return "last", _BYTES + _DROPS
    if header == _COLUMNS + _DROP_COLUMNS + _ERROR_COLUMNS:
        return "wide", _BYTES + _DROPS + _ERRORS
    raise ValueError(line)


def _table(lines: Lines) -> dict[str, MonitoredInterface]:
    header = lines.require(".+")[0]
    position, columns = _header(header)
    heading = header[header.index("InBytes") :].removesuffix("Interface")
    entries: dict[str, MonitoredInterface] = {}
    while (
        lines.line
        and not lines.line.startswith("Quit=")
        and not re.fullmatch(_TIMER, lines.line)
    ):
        row = lines.line
        if position == "wide":
            raw = lines.require(r"Interface\s*:\s*(\S+)")[1]
            values = lines.require(".+")[0]
            row += " " + values
        elif position == "first" and re.fullmatch(_NAME, row):
            raw = lines.require(_NAME)[0]
            values = lines.require(".+")[0]
            row += " " + values
        else:
            match = lines.require(
                r"(\S+)\s+(.+)" if position == "first" else r"(.+?)\s+(\S+)"
            )
            raw, values = (
                (match[1], match[2]) if position == "first" else (match[2], match[1])
            )
        if not re.fullmatch(_NAME, raw):
            raise ValueError(row)
        name = canonical_interface_name(raw, os=OS.CISCO_IOSXR)
        check_new(entries, name, row)
        entries[name] = _brief(values, columns, row, heading)
    return entries


def _stat(lines: Lines, stats: dict[str, int | str], *, errors: bool) -> None:
    row = lines.require(r"(Input|Output)\s+([^:]+):\s*(.*)")
    key = row[1].lower() + "_" + row[2].lower().replace(" ", "_")
    value = row[3]
    if not value or (value.isdecimal() and lines.line.isdecimal()):
        value = (value + " " + lines.require(r"\d+(?:\s+\d+)?")[0]).strip()
    if not errors and key in {"input_pps", "output_pps"}:
        _store(stats, key, value, row[0])
    elif not errors and key in {"input_kbps_(rate)", "output_kbps_(rate)"}:
        rate = re.fullmatch(r"(\S+)\s+\(\s*([^\s%]+)%?\)", value)
        if not rate:
            raise ValueError(row[0])
        _store(stats, key.removesuffix("_(rate)"), rate[1], row[0])
        _store(stats, row[1].lower() + "_percent", rate[2], row[0])
    else:
        allowed = (
            _ERRORS if errors else _BYTES + _DROPS + ("input_packets", "output_packets")
        )
        pair = value.split()
        if key not in allowed or len(pair) not in {1, 2}:
            raise ValueError(row[0])
        # The two right-aligned values end at columns 43 and 72.
        if len(pair) == 1 and row.end(3) > 43:
            _store(stats, key + "_delta", pair[0], row[0])
        else:
            _store(stats, key, pair[0], row[0])
            if len(pair) == 2:
                _store(stats, key + "_delta", pair[1], row[0])


def _detail(lines: Lines) -> dict[str, MonitoredInterface]:
    prefix = lines.take(r"\S+/")
    state = lines.require(r"(\S+) is (.+?), line protocol is (.+)")
    name = canonical_interface_name(
        (prefix[0] if prefix else "") + state[1], os=OS.CISCO_IOSXR
    )
    entry = MonitoredInterface()
    if not placeholder(state[2]):
        entry["status"] = state[2]
    if not placeholder(state[3]):
        entry["line_protocol"] = state[3]
    if encap := lines.take(r"Encapsulation (.+)"):
        if not placeholder(encap[1]):
            entry["encapsulation"] = encap[1]
    if header := lines.take(r"Traffic Stats:\((\d+) second rates\)\s+Delta"):
        traffic: dict[str, int | str] = {"rate_interval_seconds": int(header[1])}
        while lines.line.startswith(("Input", "Output")):
            _stat(lines, traffic, errors=False)
        entry["traffic"] = cast(TrafficStats, traffic)
    if lines.take("Errors Stats:"):
        errors: dict[str, int | str] = {}
        while lines.line.startswith(("Input", "Output")):
            _stat(lines, errors, errors=True)
        if errors:
            entry["errors"] = cast(ErrorStats, errors)
    return {name: entry}


def _screens(output: str) -> Lines:
    # A terminal log or an interactive shell can precede the command echo.
    output = re.sub(
        r"^\s*(?:[^\n]*%UNICON-INFO: .+|In \[\d+\]: .+)\n", "", output, count=1
    )
    output = re.sub(r"^\s*(?:\S*#\s*)?monitor interface[^\n]*\n", "", output, count=1)
    return Lines(without_prompt(output))


@register(OS.CISCO_IOSXR, "monitor interface")
@register(OS.CISCO_IOSXR, "monitor interface full-name")
@register(OS.CISCO_IOSXR, "monitor interface filter physical")
@register(OS.CISCO_IOSXR, _INTERFACES, doc_template="monitor interface <interface>")
@register(
    OS.CISCO_IOSXR,
    _INTERFACES + " full-name",
    doc_template="monitor interface <interface> full-name",
)
@register(
    OS.CISCO_IOSXR,
    _INTERFACES + " wide full-name",
    doc_template="monitor interface <interface> wide full-name",
)
class MonitorInterfaceParser(
    BaseParser[MonitorInterfaceResult, "MonitorInterfaceResultWithNulls"]
):
    """Parse monitor interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> MonitorInterfaceResult:
        """Read monitor interface output."""
        lines = _screens(output)
        samples: dict[str, MonitorSample] = {}
        while lines.line:
            timer = lines.require(_TIMER)
            check_new(samples, timer[2], timer[0])
            sample = MonitorSample(hostname=timer[1], sys_uptime=timer[3])
            if protocol := lines.take(r"Protocol:\s*(.+)"):
                if not placeholder(protocol[1]):
                    sample["protocol"] = protocol[1]
                if interfaces := _table(lines):
                    sample["interfaces"] = interfaces
            elif lines.line:
                sample["interfaces"] = _detail(lines)
            if lines.take(r"Quit='q',.+"):
                lines.require(r"Next(?: set)?='n',.+")
                lines.take(r"(?:\(General=|Brief=).+")
            samples[timer[2]] = sample
        if not any(s.get("interfaces") for s in samples.values()):
            raise ValueError("No monitored interfaces")
        return {"samples": samples}
