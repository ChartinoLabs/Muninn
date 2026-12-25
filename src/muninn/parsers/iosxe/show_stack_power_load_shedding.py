"""Parse IOS-XE 'show stack-power load-shedding' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset, output_lines
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

from .show_stack_power_detail import PowerStackName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_stack_power_load_shedding import (
        ShowStackPowerLoadSheddingResultWithNulls,
    )


class PowerStack(TypedDict):
    """Power stack summary in watts."""

    mode: str
    topology: str
    total_power_w: NotRequired[int]
    reserved_power_w: NotRequired[int]
    allocated_power_w: NotRequired[int]
    switch_available_power_w: NotRequired[int]
    num_switches: NotRequired[int]
    num_power_supplies: NotRequired[int]


class PowerReadings(TypedDict, total=False):
    """Consumed and allocated wattages for a switch or the totals row."""

    consumed_switch_w: float
    consumed_high_w: float
    consumed_low_w: float
    allocated_high_w: float
    allocated_low_w: float


class SwitchEntry(PowerReadings):
    """Switch priorities and power readings."""

    power_stack_name: str
    switch_priority: NotRequired[int]
    high_port_priority: NotRequired[int]
    low_port_priority: NotRequired[int]


class ShowStackPowerLoadSheddingResult(TypedDict):
    """Stack summaries and the independently reported switch table."""

    power_stacks: dict[PowerStackName, PowerStack]
    switches: NotRequired[dict[SwitchNumber, SwitchEntry]]
    totals: NotRequired[PowerReadings]


_SUMMARY_HEADERS = {
    "Power Stack Stack Stack Total Rsvd Alloc Sw_Avail Num Num",
    "Name Mode Topolgy Pwr(W) Pwr(W) Pwr(W) Pwr(W) SW PS",
}


_SUMMARY_ROW = re.compile(r"(\S+)\s+(\S+)\s+(\S+)" + rf"\s+({NUMBER})" * 6)
_WATTS = rf"\s+(\d+(?:\.\d+)?|{MISSING})"
_READINGS = _WATTS * 5
_SWITCH = re.compile(
    rf"(\d+)\s+(\S+)\s+({NUMBER})-\s*({NUMBER})\s*-\s*({NUMBER})" + _READINGS
)
_TOTALS = re.compile("Totals:" + _READINGS)
_HEADERS = _SUMMARY_HEADERS | {
    "Power Stack Priority Consumd Consumd Consumd Alloc Alloc",
    "SW Name Sw-Hi-Lo Sw(W) Hi(W) Lo(W) Hi(W) Lo(W)",
}


def _readings(match: re.Match[str]) -> PowerReadings:
    keys = (
        "consumed_switch_w",
        "consumed_high_w",
        "consumed_low_w",
        "allocated_high_w",
        "allocated_low_w",
    )
    return cast(
        PowerReadings,
        {
            key: float(value)
            for key, value in zip(keys, match.groups()[-5:], strict=True)
            if value and not is_unset(value)
        },
    )


def _add_summary(line: str, stacks: dict[str, PowerStack]) -> None:
    match = _SUMMARY_ROW.fullmatch(line)
    if not match or match[1] in stacks:
        raise ValueError(f"Invalid or duplicate power stack: {line}")
    keys = (
        "total_power_w",
        "reserved_power_w",
        "allocated_power_w",
        "switch_available_power_w",
        "num_switches",
        "num_power_supplies",
    )
    entry = PowerStack(mode=match[2], topology=match[3])
    for key, value in zip(keys, match.groups()[3:], strict=True):
        if not is_unset(value):
            cast(dict[str, object], entry)[key] = int(value)
    stacks[match[1]] = entry


def _fill_blanks(line: str, columns: list[int]) -> str:
    """Preserve the positions of sparse wattages in the padded table."""
    start = columns[0]
    if len(line) <= start or not line[start - 1].isspace():
        return line
    values = [
        line[i:j].strip()
        for i, j in zip(columns, [*columns[1:], len(line)], strict=True)
    ]
    return line[:start].rstrip() + " " + " ".join(v or "-" for v in values)


def _add_switch(
    line: str, result: ShowStackPowerLoadSheddingResult, columns: list[int]
) -> None:
    original = line
    if columns and not (_SWITCH.fullmatch(line) or _TOTALS.fullmatch(line)):
        line = _fill_blanks(line, columns)
    if match := _TOTALS.fullmatch(line):
        if "totals" in result:
            raise ValueError(f"Repeated totals: {original}")
        result["totals"] = _readings(match)
        return
    switches = result.setdefault("switches", {})
    match = _SWITCH.fullmatch(line)
    if not match or match[1] in switches:
        raise ValueError(f"Invalid or duplicate switch power: {original}")
    entry = SwitchEntry(power_stack_name=match[2], **_readings(match))
    if not is_unset(match[3]):
        entry["switch_priority"] = int(match[3])
    if not is_unset(match[4]):
        entry["high_port_priority"] = int(match[4])
    if not is_unset(match[5]):
        entry["low_port_priority"] = int(match[5])
    switches[match[1]] = entry


@register(OS.CISCO_IOSXE, "show stack-power load-shedding")
class ShowStackPowerLoadSheddingParser(
    BaseParser[
        ShowStackPowerLoadSheddingResult, "ShowStackPowerLoadSheddingResultWithNulls"
    ]
):
    """Parse 'show stack-power load-shedding' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ENVIRONMENT, ParserTag.POE, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowStackPowerLoadSheddingResult:
        """Parse both tables and keep totals at the precision shown."""
        result = ShowStackPowerLoadSheddingResult(power_stacks={})
        columns = None
        for raw in output_lines(output, r"stack-power load-shedding"):
            line = raw.strip()
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            header = " ".join(line.split())
            if header in _HEADERS:
                if header.startswith("SW Name"):
                    columns = [m.start() for m in re.finditer(r"\S+", line)][-5:]
                    if "  " not in line:
                        columns = []
            elif columns is not None:
                _add_switch(line, result, columns)
            else:
                _add_summary(line, result["power_stacks"])
        if not result["power_stacks"]:
            raise ValueError("No power stack summaries")
        return result
