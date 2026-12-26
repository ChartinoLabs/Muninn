"""Parse IOS-XE FEP power and fan readings."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import command_body
from ._fields import cli_lines, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.test_platform_hardware_fep_switch_dump_statistics import (
        TestFepDumpStatisticsResultWithNulls,
    )


class TestFepDumpStatisticsResult(TypedDict, total=False):
    """Input, output, temperature, fan speed, and status registers."""

    input_voltage_v: float
    input_current_a: float
    input_power_w: float
    output_voltage_v: float
    output_current_a: float
    output_power_w: float
    inlet_temp_degrees: float
    outlet_temp_degrees: float
    hot_spot_temp_degrees: float
    fan_speed_rpm: int
    status_word: str
    status_fans: str
    vout_mode: str


_READINGS = {
    "Input voltage": ("input_voltage_v", "V"),
    "Input current": ("input_current_a", "A"),
    "Input power": ("input_power_w", "W"),
    "Output voltage": ("output_voltage_v", "V"),
    "Output current": ("output_current_a", "A"),
    "Output power": ("output_power_w", "W"),
    "Inlet temp": ("inlet_temp_degrees", "degrees"),
    "Outlet temp": ("outlet_temp_degrees", "degrees"),
    "Hot-spot temp": ("hot_spot_temp_degrees", "degrees"),
    "Fan speed": ("fan_speed_rpm", "RPM"),
    "Status word": ("status_word", ""),
    "Status fans": ("status_fans", ""),
    "VOUT_MODE": ("vout_mode", ""),
}


def _reading(value: str, unit: str, line: str) -> str | int | float:
    if not unit and re.fullmatch(r"0x[\da-fA-F]+", value):
        return value
    if unit == "RPM" and (rpm := re.fullmatch(r"(\d+)\s*RPM", value)):
        return int(rpm[1])
    if (
        unit
        and unit != "RPM"
        and (m := re.fullmatch(rf"(-?\d+(?:\.\d+)?)\s*{unit}", value))
    ):
        return float(m[1])
    raise ValueError(f"Invalid FEP reading: {line}")


@register(
    OS.CISCO_IOSXE,
    r"test platform hardware fep switch (?P<switch>\d+) (?P<slot>\S+) "
    r"dump-statistics",
    doc_template="test platform hardware fep switch <switch> <slot> dump-statistics",
)
class TestFepDumpStatisticsParser(
    BaseParser[TestFepDumpStatisticsResult, "TestFepDumpStatisticsResultWithNulls"]
):
    """Parse FEP power and fan readings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> TestFepDumpStatisticsResult:
        """Read FEP power and fan readings."""
        body = command_body(
            output, r"test platform hardware fep switch \S+ \S+ dump-statistics"
        )
        values: dict[str, object] = {}
        seen: set[str] = set()
        for line in cli_lines(body):
            label, sep, value = line.partition(":")
            label = label.strip()
            if not sep or label not in _READINGS or label in seen:
                raise ValueError(f"Unexpected FEP field: {line}")
            seen.add(label)
            key, unit = _READINGS[label]
            value = value.strip()
            if not is_placeholder(value) and not (
                unit
                and value.endswith(unit)
                and is_placeholder(value.removesuffix(unit).strip())
            ):
                values[key] = _reading(value, unit, line)
        if not values:
            raise ValueError("No FEP readings")
        return cast(TestFepDumpStatisticsResult, values)
