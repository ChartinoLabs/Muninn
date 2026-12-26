"""Parser for 'show chassis power' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._chassis import PLACEHOLDER, ComponentName, blocks, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_power import (
        ShowChassisPowerResultWithNulls,
    )


ZoneName = Annotated[str, SchemaDoc("Power zone name.")]


class DcInput(TypedDict):
    """Input status and reported feed connections."""

    status: NotRequired[str]
    feed_expected: NotRequired[str]
    feed_connected: NotRequired[str]


class DcOutput(TypedDict):
    """Power supplied to a zone."""

    power_w: NotRequired[float]
    zone: NotRequired[str]
    current_a: NotRequired[float]
    voltage_v: NotRequired[float]
    load_percent: NotRequired[float]


class Capacity(TypedDict):
    """Rated and maximum capacities."""

    capacity_w: NotRequired[int]
    maximum_capacity_w: NotRequired[int]


class PowerModule(Capacity):
    """Power supply module state and measurements."""

    state: NotRequired[str]
    input: NotRequired[str]
    dc_input: NotRequired[DcInput]
    dc_output: NotRequired[DcOutput]


class PowerZone(Capacity):
    """Zone allocation and usage."""

    allocated_power_w: NotRequired[int]
    remaining_power_w: NotRequired[int]
    actual_usage_w: NotRequired[float]


class SystemPower(TypedDict):
    """Zone measurements and reported system totals."""

    zones: NotRequired[dict[ZoneName, PowerZone]]
    total_system_capacity_w: NotRequired[int]
    maximum_system_capacity_w: NotRequired[int]
    total_remaining_power_w: NotRequired[int]


class ShowChassisPowerResult(TypedDict):
    """Power supply modules and system power budget."""

    modules: NotRequired[dict[ComponentName, PowerModule]]
    system: NotRequired[SystemPower]


def _measurement(unit: str, number: str = r"\d+(?:\.\d+)?") -> str:
    # A placeholder may replace the value alone or the entire measurement.
    return rf"({number}(?={unit})|{PLACEHOLDER})(?:{unit})?"


_WATTS = _measurement(" W", r"\d+")
_CAPACITY = re.compile(rf"Capacity:\s+{_WATTS} \(maximum {_WATTS}\)")
_INPUT = re.compile(
    r"DC input:\s+([^()]+?)(?: \((.+?) feed expected, (.+?) feed connected\))?"
)
_OUTPUT = re.compile(
    rf"DC output:\s+{_measurement(' W')} \((.+?), {_measurement(' A')} at "
    rf"{_measurement(' V')}, {_measurement('%')} of capacity\)"
)


def _capacity(entry: Capacity, match: re.Match[str]) -> None:
    check_new(entry, "maximum_capacity_w", match[0])
    check_new(entry, "capacity_w", match[0])
    if present(match[1]):
        entry["capacity_w"] = int(match[1])
    if present(match[2]):
        entry["maximum_capacity_w"] = int(match[2])


def _input(match: re.Match[str]) -> DcInput:
    dc: DcInput = {}
    if present(match[1]):
        dc["status"] = match[1]
    if match[2] and present(match[2]):
        dc["feed_expected"] = match[2]
    if match[3] and present(match[3]):
        dc["feed_connected"] = match[3]
    return dc


def _output(match: re.Match[str]) -> DcOutput:
    dc: DcOutput = {}
    if present(match[1]):
        dc["power_w"] = float(match[1])
    if present(match[2]):
        dc["zone"] = match[2]
    if present(match[3]):
        dc["current_a"] = float(match[3])
    if present(match[4]):
        dc["voltage_v"] = float(match[4])
    if present(match[5]):
        dc["load_percent"] = float(match[5])
    return dc


def _module(rows: list[str]) -> PowerModule:
    entry: PowerModule = {}
    for row in rows:
        if match := _CAPACITY.fullmatch(row):
            _capacity(entry, match)
        elif match := _INPUT.fullmatch(row):
            check_new(entry, "dc_input", row)
            entry["dc_input"] = _input(match)
        elif match := _OUTPUT.fullmatch(row):
            check_new(entry, "dc_output", row)
            entry["dc_output"] = _output(match)
        elif match := re.fullmatch(r"State:\s+(.+)", row):
            check_new(entry, "state", row)
            if present(match[1]):
                entry["state"] = match[1]
        elif match := re.fullmatch(r"Input:\s+(.+)", row):
            check_new(entry, "input", row)
            if present(match[1]):
                entry["input"] = match[1]
        else:
            raise ValueError(f"Invalid power module row: {row}")
    return entry


def _zone(zone: PowerZone, row: str) -> None:
    if match := _CAPACITY.fullmatch(row):
        _capacity(zone, match)
    elif match := re.fullmatch(
        rf"Allocated power:\s+{_WATTS} \({_WATTS} remaining\)", row
    ):
        check_new(zone, "remaining_power_w", row)
        check_new(zone, "allocated_power_w", row)
        if present(match[1]):
            zone["allocated_power_w"] = int(match[1])
        if present(match[2]):
            zone["remaining_power_w"] = int(match[2])
    elif match := re.fullmatch(rf"Actual usage:\s+{_measurement(' W')}", row):
        check_new(zone, "actual_usage_w", row)
        if present(match[1]):
            zone["actual_usage_w"] = float(match[1])
    else:
        raise ValueError(f"Invalid power zone row: {row}")


def _system(rows: list[str]) -> SystemPower:
    system: SystemPower = {}
    zone = None
    for row in rows:
        if match := re.fullmatch(r"(.+ Zone):", row):
            zones = system.setdefault("zones", {})
            check_new(zones, match[1], row)
            zone = zones[match[1]] = PowerZone()
        elif match := re.fullmatch(
            rf"Total system capacity:\s+{_WATTS} \(maximum {_WATTS}\)", row
        ):
            check_new(system, "maximum_system_capacity_w", row)
            check_new(system, "total_system_capacity_w", row)
            if present(match[1]):
                system["total_system_capacity_w"] = int(match[1])
            if present(match[2]):
                system["maximum_system_capacity_w"] = int(match[2])
        elif match := re.fullmatch(rf"Total remaining power:\s+{_WATTS}", row):
            check_new(system, "total_remaining_power_w", row)
            if present(match[1]):
                system["total_remaining_power_w"] = int(match[1])
        elif zone is not None:
            _zone(zone, row)
        else:
            raise ValueError(f"Invalid system power row: {row}")
    return system


@register(OS.JUNIPER_JUNOS, "show chassis power")
class ShowChassisPowerParser(
    BaseParser[ShowChassisPowerResult, "ShowChassisPowerResultWithNulls"]
):
    """Parse 'show chassis power' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowChassisPowerResult:
        """Parse the CLI output."""
        groups = blocks(lines(output, cls.command), r"(PSM \d+|System):")
        result = ShowChassisPowerResult()
        for key, rows in groups.items():
            if not rows:
                raise ValueError(f"Missing power information for {key}")
            if key == "System":
                result["system"] = _system(rows)
            else:
                result.setdefault("modules", {})[key] = _module(rows)
        return result
