"""Parse 'show environment power detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import aligned_cells, counts, insert, lines, placeholder
from muninn.parsers.nxos.show_environment import (
    _POWER_SUMMARY_STR_PATTERNS,
    ModuleEntry,
    ModuleId,
    PowerSummary,
    PowerSupplyEntry,
    SupplyNumber,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_environment_power_detail import (
        ShowEnvironmentPowerDetailResultWithNulls,
    )


class SupplyDetails(TypedDict):
    """Power supply readings, including separate inlet measurements."""

    total_capacity_watts: NotRequired[int]
    voltage_volts: NotRequired[int]
    pin_watts: NotRequired[float]
    pin_total_watts: NotRequired[float]
    pin_a_watts: NotRequired[float]
    pin_b_watts: NotRequired[float]
    vin_volts: NotRequired[float]
    vin_b_volts: NotRequired[float]
    iin_amps: NotRequired[float]
    iin_b_amps: NotRequired[float]
    pout_watts: NotRequired[float]
    vout_volts: NotRequired[float]
    iout_amps: NotRequired[float]
    cord: NotRequired[str]
    software_alarm: NotRequired[str]


class UsageDetails(TypedDict, total=False):
    """Reserved power and inlet cord status."""

    supervisor_watts: int
    fabric_modules_watts: int
    fan_modules_watts: int
    total_reserved_watts: int
    all_inlet_cords_connected: str


class ShowEnvironmentPowerDetailResult(TypedDict):
    """Supply and module tables, usage summary, and detailed readings."""

    voltage_volts: NotRequired[int]
    power_supplies: dict[SupplyNumber, PowerSupplyEntry]
    modules: NotRequired[dict[ModuleId, ModuleEntry]]
    power_summary: NotRequired[PowerSummary]
    power_usage_details: NotRequired[UsageDetails]
    power_supply_details: NotRequired[dict[SupplyNumber, SupplyDetails]]


_SECTIONS = {
    "Module Model Draw Allocated Status": "modules",
    "Power Usage Summary:": "power_summary",
    "Power Usage details:": "power_usage_details",
    "Power supply details:": "power_supply_details",
}
_GRID_A = "total_grid_a_capacity_watts"
_GRID_B = "total_grid_b_capacity_watts"
_TOTALS = {
    "Total Power Capacity (based on configured mode)": "total_capacity_watts",
    "Total Grid-A (first inlet of all PS slots) Power Capacity": _GRID_A,
    "Total Grid-B (second inlet of all PS slots) Power Capacity": _GRID_B,
    "Total Grid-A (first half of PS slots) Power Capacity": _GRID_A,
    "Total Grid-B (second half of PS slots) Power Capacity": _GRID_B,
    "Total Power of all Inputs (cumulative)": "total_power_all_inputs_watts",
    "Total Power Output (actual draw)": "total_power_output_watts",
    "Total Power Input (actual draw)": "total_power_input_watts",
    "Total Power Allocated (budget)": "total_power_allocated_watts",
    "Total Power Available for additional modules": "total_power_available_watts",
}
_RESERVED = {
    "Power reserved for Supervisor(s)": "supervisor_watts",
    "Power reserved for Fabric Module(s)": "fabric_modules_watts",
    "Power reserved for Fabric, SC Module(s)": "fabric_modules_watts",
    "Power reserved for Fan Module(s)": "fan_modules_watts",
    "Total power reserved for Sups,Fabrics,Fans": "total_reserved_watts",
    "Total power reserved for Sups,SCs,Fabrics,Fans": "total_reserved_watts",
}
_SUPPLY = re.compile(r"PS_(\d+) total capacity:\s+(\S+)(?: W)?\s+Voltage:(\S+?)V?")
_READINGS = {
    "Pin": ("pin_watts", "W"),
    "Pin total": ("pin_total_watts", "W"),
    "Pin A": ("pin_a_watts", "W"),
    "Pin B": ("pin_b_watts", "W"),
    "Vin": ("vin_volts", "V"),
    "Vin B": ("vin_b_volts", "V"),
    "Iin": ("iin_amps", "A"),
    "Iin B": ("iin_b_amps", "A"),
    "Pout": ("pout_watts", "W"),
    "Vout": ("vout_volts", "V"),
    "Iout": ("iout_amps", "A"),
}


def _usage(entry: dict[str, object], line: str) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    if label == "Are all inlet cords connected" and value:
        insert(entry, "all_inlet_cords_connected", value, line)
    elif label in _RESERVED and value:
        if placeholder(value.removesuffix(" W")):
            return
        if not re.fullmatch(r"\d+ W", value):
            raise ValueError(f"Invalid reserved power: {line}")
        insert(entry, _RESERVED[label], int(value[:-2]), line)
    else:
        raise ValueError(f"Invalid power usage row: {line}")


def _reading(entry: dict[str, object], line: str) -> None:
    if line == "Hardware alarm_bits":
        return
    if line.startswith("Cord "):
        insert(entry, "cord", line[5:], line)
        return
    if line.startswith("Software-Alarm: "):
        insert(entry, "software_alarm", line.split(": ", 1)[1], line)
        return
    for token in re.split(r"\s+(?=[A-Z][a-z]+(?: \w+)?:)", line):
        label, sep, value = token.partition(":")
        if not sep or label not in _READINGS:
            raise ValueError(f"Invalid supply reading: {line}")
        key, unit = _READINGS[label]
        if placeholder(value) or (value.endswith(unit) and placeholder(value[:-1])):
            continue
        if not re.fullmatch(rf"\d+(?:\.\d+)?{unit}", value):
            raise ValueError(f"Invalid supply reading: {line}")
        insert(entry, key, float(value[:-1]), line)


def _summary(summary: dict[str, object], line: str) -> None:
    for pattern, key in _POWER_SUMMARY_STR_PATTERNS:
        if match := pattern.fullmatch(line):
            insert(summary, key, match["value"], line)
            return
    label, _, value = line.removesuffix(" W").rpartition(" ")
    key = _TOTALS.get(label.rstrip())
    if not key:
        raise ValueError(f"Invalid power summary: {line}")
    if placeholder(value):
        return
    if not line.endswith(" W") or not re.fullmatch(r"\d+(?:\.\d+)?", value):
        raise ValueError(f"Invalid power summary: {line}")
    insert(summary, key, float(value), line)


def _power_row(result: dict[str, Any], line: str) -> None:
    modules = "modules" in result
    # Keep the column offsets for blank models and wattages.
    positions = (0, 9, 35, 48, 58) if modules else (0, 9, 32, 50, 62, 72)
    cells = aligned_cells(re.sub(r" W(?=\s)", "  ", line), positions)
    number, model, *watts, status = cells
    if not re.fullmatch(r"[A-Za-z]*\d+" if modules else r"\d+", number) or not status:
        raise ValueError(f"Invalid power table row: {line}")
    entry: dict[str, Any] = {"status": status}
    if not placeholder(model) and model.strip("-"):
        entry["model"] = model
    if modules:
        for key, value in zip(
            ("actual_draw_watts", "power_allocated_watts"), watts, strict=True
        ):
            if not placeholder(value):
                if not re.fullmatch(r"\d+(?:\.\d+)?", value):
                    raise ValueError(f"Invalid module power: {line}")
                entry[key] = float(value)
        insert(result["modules"], number, entry, line)
    else:
        keys = ("actual_output_watts", "actual_input_watts", "total_capacity_watts")
        entry.update(counts(keys, watts, line))
        insert(result.setdefault("power_supplies", {}), number, entry, line)


def _table(result: dict[str, Any], line: str) -> None:
    if SEPARATOR_DASH_SPACE_RE.fullmatch(line) or " ".join(line.split()) in {
        "Power Supply:",
        "Power Actual Actual Total",
        "Supply Model Output Input Capacity Status",
        "(Watts ) (Watts ) (Watts )",
        "Actual Power",
        "(Watts ) (Watts )",
        "N/A - Per module power not available",
    }:
        return
    if match := re.fullmatch(r"Voltage: (\S+) Volts", line):
        for key, voltage in counts(("voltage_volts",), [match[1]], line).items():
            insert(result, key, voltage, line)
    else:
        _power_row(result, line)


@register(OS.CISCO_NXOS, "show environment power detail")
class ShowEnvironmentPowerDetailParser(
    BaseParser[
        ShowEnvironmentPowerDetailResult, "ShowEnvironmentPowerDetailResultWithNulls"
    ]
):
    """Read power allocation and individual power supply measurements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ENVIRONMENT, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentPowerDetailResult:
        """Parse 'show environment power detail' output."""
        result: dict[str, Any] = {}
        section = "tables"
        entry: dict[str, object] | None = None
        for line in lines(output, "show environment power detail"):
            heading = " ".join(line.split())
            if heading in _SECTIONS:
                section = _SECTIONS[heading]
                insert(result, section, {}, line)
            elif section in {"tables", "modules"}:
                _table(result, line)
            elif section == "power_summary":
                _summary(result[section], line)
            elif section == "power_usage_details":
                _usage(result[section], line)
            elif match := _SUPPLY.fullmatch(line):
                entry = dict(
                    counts(
                        ("total_capacity_watts", "voltage_volts"),
                        [match[2], match[3]],
                        line,
                    )
                )
                insert(result[section], match[1], entry, line)
            elif entry is not None:
                _reading(entry, line)
            else:
                raise ValueError(f"Expected supply heading: {line}")
        if not ShowEnvironmentPowerDetailResult.__required_keys__ <= result.keys():
            raise ValueError("Incomplete power detail")
        return cast(ShowEnvironmentPowerDetailResult, result)
