"""Parse IOS-XE show platform hardware chassis fantray detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import (
    CELL,
    add,
    cli_lines,
    counter_value,
    is_placeholder,
    named_blocks,
    read_fields,
    sparse_row,
)
from .show_power_detail import FanTrayLabel

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_chassis_fantray_detail import (
        ShowPlatformHardwareChassisFantrayDetailResultWithNulls,
    )


RowNumber = Annotated[str, SchemaDoc("Fan row number printed in the table.")]
FanLabel = Annotated[str, SchemaDoc("Fan label, such as Fan1 or FAN1.")]


class FanSpeed(TypedDict, total=False):
    """Inlet and outlet speeds and PWM setting."""

    inlet_rpm: int
    outlet_rpm: int
    pwm_percent: int


class Tray(FanSpeed, total=False):
    """Fan readings and operating parameters for one tray."""

    fans: dict[FanLabel, FanSpeed]
    rows: dict[RowNumber, FanSpeed]
    air_flow_direction: str
    auto_poll_status: bool | str
    auto_poll_interval_seconds: float
    control_mode: str
    temperatures_celsius: dict[SensorName, int]
    input_voltage_volts: float
    input_current_amps: float
    input_power_watts: float
    beacon_led: str
    status_led: str


class FanRow(TypedDict, total=False):
    """Row of fan speeds, throttle, and environmental readings."""

    fan_speeds_rpm: dict[FanLabel, int]
    throttle_percent: int
    interrupt_source: str
    temp: int
    press: int


class ShowPlatformHardwareChassisFantrayDetailResult(TypedDict, total=False):
    """Tray readings or a chassis-wide fan table."""

    fan_trays: dict[FanTrayLabel, Tray]
    control_mode: str
    monitor_mode: str
    duty_cycle_percent: float
    rows: dict[RowNumber, FanRow]
    global_interrupt_source_register: str
    global_version: str
    beacon_led_status: str
    status_led: str


_MODE = re.compile(
    r"Control Mode:\s*(.+?), Monitor Mode:\s*(.+?), Duty Cycle:\s*(.+?)%?"
)
_TRAY = re.compile(r"(FT\d+|Fan tray-\d+):")
_SPEED = re.compile(
    rf"(?:(FAN\d+) )?Inlet:\s*(\d+ RPM|{PLACEHOLDER}(?: RPM)?), "
    rf"Outlet:\s*(\d+ RPM|{PLACEHOLDER}(?: RPM)?)"
    rf"(?:, PWM:\s*({NUMBER})%?)?"
)
_ROW = re.compile(rf"(\d+)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})%?")
_SENSORS = {
    "Auto Poll Interval": ("auto_poll_interval_seconds", "Seconds"),
    "Input Voltage": ("input_voltage_volts", "V"),
    "Input Current": ("input_current_amps", "A"),
    "Input Power": ("input_power_watts", "W"),
}
_LABELS = {
    "Air Flow Direction": "air_flow_direction",
    "Auto Poll Status": "auto_poll_status",
    "Control Mode": "control_mode",
    "Beacon LED": "beacon_led",
    "Status LED": "status_led",
}
_GLOBAL = {
    "Fantray global interrupt source register": "global_interrupt_source_register",
    "Fantray global version": "global_version",
    "Fantray beacon LED status": "beacon_led_status",
    "Fantray status LED": "status_led",
}


def _temperature(raw: str, line: str) -> int:
    if not re.fullmatch(r"-?\d+", raw):
        raise ValueError(f"Invalid temperature: {line}")
    return int(raw)


def _decimal(raw: str, line: str) -> float:
    if not re.fullmatch(r"-?\d+(?:\.\d+)?", raw):
        raise ValueError(f"Invalid fan reading: {line}")
    return float(raw)


def _detail(tray: Tray, line: str) -> None:
    label, sep, value = line.removeprefix("Fantray ").partition(":")
    label, value = label.strip(), value.strip()
    if not sep:
        raise ValueError(f"Invalid tray field: {line}")
    if label.startswith("Temperature "):
        raw = value.removesuffix(" C")
        if not is_placeholder(raw):
            add(
                tray.setdefault("temperatures_celsius", {}),
                label.split(" ", 1)[1],
                _temperature(raw, line),
                line,
            )
    elif label in _SENSORS:
        key, unit = _SENSORS[label]
        raw = value.removesuffix(" " + unit)
        if not is_placeholder(raw):
            add(cast(dict, tray), key, _decimal(raw, line), line)
    elif label in _LABELS:
        if not is_placeholder(value):
            state = (
                {"true": True, "false": False}.get(value.lower(), value)
                if label == "Auto Poll Status"
                else value
            )
            add(cast(dict, tray), _LABELS[label], state, line)
    else:
        raise ValueError(f"Unknown tray field: {line}")


def _speed(match: re.Match[str]) -> FanSpeed:
    speed = FanSpeed()
    for key, raw in zip(
        ("inlet_rpm", "outlet_rpm", "pwm_percent"), match.groups()[1:], strict=True
    ):
        if raw and not is_placeholder(raw := raw.removesuffix(" RPM")):
            cast(dict, speed)[key] = int(raw)
    return speed


def _tray(lines: list[str]) -> Tray:
    tray = Tray()
    for line in lines:
        if " ".join(line.split()) in {
            "Row Inlet Outlet PWM",
            "RPM RPM",
        } or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if match := _SPEED.fullmatch(line):
            if match[1]:
                add(tray.setdefault("fans", {}), match[1], _speed(match), line)
            else:
                for key, value in _speed(match).items():
                    add(cast(dict, tray), key, value, line)
        elif match := _ROW.fullmatch(sparse_row(line, (2, 10, 20))):
            add(tray.setdefault("rows", {}), match[1], _speed(match), line)
        else:
            _detail(tray, line)
    if not tray:
        raise ValueError("Missing tray data")
    return tray


def _fan_row(line: str, fans: list[str]) -> tuple[str, FanRow]:
    cells = re.findall(CELL, sparse_row(line, (4, 13, 22, 31, 40, 51, 70, 77)))
    if len(cells) != len(fans) + 5 or not cells[0].isdecimal():
        raise ValueError(f"Invalid fan row: {line}")
    row = FanRow()
    for fan, cell in zip(fans, cells[1:-4], strict=True):
        if (speed := counter_value(cell, line)) is not None:
            add(row.setdefault("fan_speeds_rpm", {}), fan, speed, line)
    throttle, source, temp, press = cells[-4:]
    if (value := counter_value(throttle.removesuffix("%"), line)) is not None:
        row["throttle_percent"] = value
    if not is_placeholder(source):
        row["interrupt_source"] = source
    if not is_placeholder(temp):
        row["temp"] = _temperature(temp, line)
    if (value := counter_value(press, line)) is not None:
        row["press"] = value
    return cells[0], row


def _chassis(lines: list[str]) -> ShowPlatformHardwareChassisFantrayDetailResult:
    if len(lines) < 2 or not re.fullmatch(
        r"Row\s+(?:Fan\d+\s*\|\s*)+Throttle"
        r"\s*\|\s*Interrupt Source\s*\|\s*Temp\s*\|\s*Press",
        lines[1],
    ):
        raise ValueError(f"Invalid fan table: {lines[:2]}")
    fans = re.findall(r"Fan\d+", lines[1])
    rows: dict[str, FanRow] = {}
    labels: list[str] = []
    for line in lines[2:]:
        if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if line.startswith("Fantray "):
            labels.append(line.replace(" = ", ": "))
        else:
            number, row = _fan_row(line, fans)
            add(rows, number, row, line)
    result = cast(
        ShowPlatformHardwareChassisFantrayDetailResult,
        read_fields(labels, _GLOBAL, set(), strict=True),
    )
    if not rows:
        raise ValueError("Missing fan rows")
    result["rows"] = rows
    return result


@register(OS.CISCO_IOSXE, "show platform hardware chassis fantray detail")
@register(OS.CISCO_IOSXE, "show platform hardware chassis fantray detail all")
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware chassis fantray detail "
    r"(?P<slot>\d+)(?: switch (?P<mode>\S+))?",
    doc_template="show platform hardware chassis fantray detail <slot> [switch <mode>]",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware chassis fantray detail (?:all )?switch (?P<mode>\S+)",
    doc_template="show platform hardware chassis fantray detail [all] switch <mode>",
)
class ShowPlatformHardwareChassisFantrayDetailParser(
    BaseParser[
        ShowPlatformHardwareChassisFantrayDetailResult,
        "ShowPlatformHardwareChassisFantrayDetailResultWithNulls",
    ]
):
    """Parse show platform hardware chassis fantray detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareChassisFantrayDetailResult:
        """Extract the reported values."""
        lines = cli_lines(output)
        if lines and lines[0] == "Fantray speed(RPM)":
            return _chassis(lines)
        result = ShowPlatformHardwareChassisFantrayDetailResult()
        if lines and (mode := _MODE.fullmatch(lines[0])):
            if not is_placeholder(mode[1]):
                result["control_mode"] = mode[1]
            if not is_placeholder(mode[2]):
                result["monitor_mode"] = mode[2]
            if not is_placeholder(mode[3]):
                result["duty_cycle_percent"] = _decimal(mode[3], lines[0])
            lines = lines[1:]
        result["fan_trays"] = {
            key: _tray(rows) for key, rows in named_blocks(lines, _TRAY).items()
        }
        return result
