"""Parse IOS-XE show platform hardware chassis power-supply detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

from ._cli import PLACEHOLDER
from ._fields import CELL, add, blocks, cli_lines, is_placeholder, sparse_row
from .show_power_detail import SupplyLabel

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_chassis_power_supply_detail import (
        ShowPlatformHardwareChassisPowerSupplyDetailResultWithNulls,
    )


RegisterName = Annotated[str, SchemaDoc("Power supply register name.")]
FanNumber = Annotated[str, SchemaDoc("Power supply fan number.")]


class Register(TypedDict, total=False):
    """Fault register value and description."""

    value: str
    description: str


class Supply(TypedDict, total=False):
    """Reported status, fault registers, and sensors for one supply."""

    status: str
    registers: dict[RegisterName, Register]
    input_current_amps: float
    input_voltage_volts: float
    input_power_watts: float
    input_a_current_amps: float
    input_b_current_amps: float
    input_a_voltage_volts: float
    input_b_voltage_volts: float
    input_a_power_watts: float
    input_b_power_watts: float
    output_current_amps: float
    output_voltage_volts: float
    output_power_watts: float
    temperatures_celsius: dict[SensorName, float]
    fan_speeds_rpm: dict[FanNumber, float]
    heatsink_temperature_celsius: float


class ShowPlatformHardwareChassisPowerSupplyDetailResult(TypedDict):
    """Power supply readings by chassis slot."""

    power_supplies: dict[SupplyLabel, Supply]


_SUPPLY = r"(PS\d+)(?::(?:\s+Power-supply (.+))?| is (.+)\.)"
_READING = re.compile(
    r"(Input Voltage|Output Voltage|Input Power|Output Power|"
    r"Input Current|Output Current|Temperature\s*\d+|Fan Speed \d+)"
    r"\s*:\s*(.+)",
    re.I,
)
_UNITS = {"voltage": ("V", "volts"), "current": ("A", "amps"), "power": ("W", "watts")}
_REGISTER = re.compile(
    r"(PS\d+)\s+(\S+)\s+((?:0x[\da-fA-F]+\s+){2}0x[\da-fA-F]+"
    rf"|{PLACEHOLDER})(?:\s+(.+))?"
)
_COLUMNS = (
    "input_a_current_amps",
    "input_b_current_amps",
    "input_a_voltage_volts",
    "input_b_voltage_volts",
    "input_a_power_watts",
    "input_b_power_watts",
    "output_current_amps",
    "output_voltage_volts",
    "output_power_watts",
    "fan1",
    "fan2",
    "heatsink_temperature_celsius",
)
_HEADINGS = {
    "Slot Reg Name Reg Value Description",
    "Power Input Input Input Input Input Input Output Output Output Fan1 Fan2 Heatsink",
    "Supply CurrentA CurrentB VoltageA VoltageB PowerA PowerB "
    "Current Voltage Power Speed Speed Temperature",
    "(Slot) (A) (A) (V) (V) (W) (W) (A) (V) (W) (rpm) (rpm) (C)",
}


def _value(raw: str, unit: str, line: str) -> float | None:
    value = raw.removesuffix(" " + unit).strip() if unit else raw
    if is_placeholder(value) or value.lower() == "n.a":
        return None
    if (unit and not raw.endswith(unit)) or not re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        raise ValueError(f"Invalid measurement: {line}")
    return float(value)


def _reading(entry: Supply, line: str) -> None:
    if not (match := _READING.fullmatch(line)):
        raise ValueError(f"Invalid supply reading: {line}")
    label, raw = match.groups()
    key = label.lower().replace(" ", "_")
    if number := re.search(r"\d+$", key):
        if key.startswith("temperature"):
            if (value := _value(raw, "C", line)) is not None:
                add(
                    entry.setdefault("temperatures_celsius", {}), number[0], value, line
                )
        elif (value := _value(raw, "RPM", line)) is not None:
            add(entry.setdefault("fan_speeds_rpm", {}), number[0], value, line)
    else:
        unit, suffix = _UNITS[key.split("_")[1]]
        if (value := _value(raw, unit, line)) is not None:
            add(cast(dict, entry), f"{key}_{suffix}", value, line)


def _supplies(lines: list[str]) -> dict[str, Supply]:
    supplies: dict[str, Supply] = {}
    for header, rows in blocks(lines, _SUPPLY):
        entry = Supply()
        status = header[2] or header[3]
        if status and not is_placeholder(status):
            entry["status"] = status
        for line in rows:
            _reading(entry, line)
        if not entry:
            raise ValueError(f"Missing supply data: {header[0]}")
        add(supplies, header[1], entry, header[0])
    return supplies


def _measurements(entry: Supply, cells: list[str], line: str) -> None:
    for key, raw in zip(_COLUMNS, cells, strict=True):
        value = _value(raw, "", line)
        if value is None:
            continue
        if key.startswith("fan"):
            add(entry.setdefault("fan_speeds_rpm", {}), key[-1], value, line)
        else:
            add(cast(dict, entry), key, value, line)


def _register(entry: Supply, match: re.Match[str]) -> None:
    register = Register()
    if not is_placeholder(match[3]):
        register["value"] = match[3]
    if match[4] and not is_placeholder(match[4]):
        register["description"] = match[4]
    add(entry.setdefault("registers", {}), match[2], register, match[0])


def _tables(lines: list[str]) -> dict[str, Supply]:
    supplies: dict[str, Supply] = {}
    seen: set[str] = set()
    readings = False
    for line in lines:
        heading = " ".join(line.split())
        if heading in _HEADINGS:
            readings = heading.startswith("Power ") or readings
        elif SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        elif readings:
            slot, *cells = re.findall(CELL, sparse_row(line, tuple(range(9, 120, 10))))
            if (
                not re.fullmatch(r"PS\d+", slot)
                or slot in seen
                or len(cells) != len(_COLUMNS)
            ):
                raise ValueError(f"Invalid or duplicate supply row: {line}")
            seen.add(slot)
            _measurements(supplies.setdefault(slot, Supply()), cells, line)
        elif match := _REGISTER.fullmatch(line):
            _register(supplies.setdefault(match[1], Supply()), match)
        else:
            raise ValueError(f"Invalid register row: {line}")
    return supplies


@register(OS.CISCO_IOSXE, "show platform hardware chassis power-supply detail all")
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware chassis power-supply detail switch (?P<mode>\S+) all",
    doc_template="show platform hardware chassis power-supply detail switch <mode> all",
)
class ShowPlatformHardwareChassisPowerSupplyDetailParser(
    BaseParser[
        ShowPlatformHardwareChassisPowerSupplyDetailResult,
        "ShowPlatformHardwareChassisPowerSupplyDetailResultWithNulls",
    ]
):
    """Parse show platform hardware chassis power-supply detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareChassisPowerSupplyDetailResult:
        """Extract the reported values."""
        lines = cli_lines(output)
        supplies = (
            _tables(lines)
            if lines and lines[0].startswith(("Slot ", "Power "))
            else _supplies(lines)
        )
        if not supplies:
            raise ValueError("Missing power supply data")
        return ShowPlatformHardwareChassisPowerSupplyDetailResult(
            power_supplies=supplies
        )
