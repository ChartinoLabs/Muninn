"""Parse IOS-XE active RP voltage margins."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    counter_value,
    is_placeholder,
    sparse_row,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_voltage_margin_rp_active import (
        ShowPlatformHardwareVoltageMarginRpActiveResultWithNulls,
    )

Channel = Annotated[str, SchemaDoc("Voltage channel number.")]


class RailEntry(TypedDict):
    """Voltage measurements and margin settings for one rail."""

    rail_name: NotRequired[str]
    voltage_mv: NotRequired[float]
    nominal_voltage_mv: NotRequired[float]
    min_margin: NotRequired[float]
    change_percent: NotRequired[float]
    max_margin: NotRequired[float]
    monitor: NotRequired[int]


class ShowPlatformHardwareVoltageMarginRpActiveResult(TypedDict):
    """Maximum channel count and voltage table."""

    max_chnl: NotRequired[int]
    channels: dict[Channel, RailEntry]


_COLUMNS = (
    "voltage_mv",
    "nominal_voltage_mv",
    "min_margin",
    "change_percent",
    "max_margin",
)
_HEADER = (
    "Channel Rail Name Voltage(mv) Nominal Voltage"
    " Min Margin % Change Max Margin Monitor"
)


def _rail(cells: list[str], line: str) -> RailEntry:
    entry = RailEntry()
    if not is_placeholder(cells[1]):
        entry["rail_name"] = cells[1]
    for key, value in zip(_COLUMNS, cells[2:-1], strict=True):
        if is_placeholder(value):
            continue
        if not re.fullmatch(r"-?\d+(?:\.\d+)?", value):
            raise ValueError(f"Invalid voltage reading: {line}")
        cast(dict[str, float], entry)[key] = float(value)
    if (monitor := counter_value(cells[-1], line)) is not None:
        entry["monitor"] = monitor
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware voltage margin switch (?P<switch>[^\s|]+) rp active",
    doc_template="show platform hardware voltage margin switch <switch> rp active",
)
@register(OS.CISCO_IOSXE, "show platform hardware voltage margin rp active")
class ShowPlatformHardwareVoltageMarginRpActiveParser(
    BaseParser[
        ShowPlatformHardwareVoltageMarginRpActiveResult,
        "ShowPlatformHardwareVoltageMarginRpActiveResultWithNulls",
    ]
):
    """Parse active RP voltage margins."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareVoltageMarginRpActiveResult:
        """Read active RP voltage margins."""
        lines = cli_lines(output)
        if not lines or not (match := re.fullmatch(rf"max chnl ({CELL})", lines[0])):
            raise ValueError(f"Missing channel count: {lines[:1]}")
        if len(lines) < 2 or lines[1].split() != _HEADER.split():
            raise ValueError(f"Expected voltage columns: {lines[1:2]}")
        channels: dict[str, RailEntry] = {}
        rows = deque(lines[2:])
        while rows:
            line = rows.popleft()
            if "---" in line and SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            # A long rail name can push the measurements onto the next line.
            if rows and re.fullmatch(r"\d+\s+\S+", line) and len(rows[0].split()) == 6:
                line += " " + rows.popleft()
            cells = re.findall(CELL, sparse_row(line, (8, 28, 42, 56, 69, 81, 94)))
            if len(cells) != 8 or not cells[0].isdecimal():
                raise ValueError(f"Invalid voltage row: {line}")
            add(channels, cells[0], _rail(cells, line), line)
        if not channels:
            raise ValueError("Missing voltage readings")
        result = ShowPlatformHardwareVoltageMarginRpActiveResult(channels=channels)
        if (maximum := counter_value(match[1], lines[0])) is not None:
            result["max_chnl"] = maximum
        return result
