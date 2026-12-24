"""Parser for 'show power' and 'show power detail' commands on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

from .show_environment_all import (
    _PS_NOT_PRESENT,
    _PS_ROW as _STACK_ROW,
    _apply_ps_not_present,
    _apply_ps_row,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_power_detail import ShowPowerDetailResultWithNulls

SupplyLabel = Annotated[
    str,
    SchemaDoc("Power supply label, such as `PS1`, or slot letter, such as `A`."),
]
FanTrayLabel = Annotated[str, SchemaDoc("Fan tray label, such as `FT1`.")]
PowerModule = Annotated[
    str, SchemaDoc("Power module heading, `Main PSU` or `POE Module`.")
]
PowerUse = Annotated[
    str, SchemaDoc("Row of the power summary, such as `System Power` or `Total`.")
]


class PowerSupplyEntry(TypedDict):
    """Schema for a single power supply entry."""

    model_no: NotRequired[str]
    type: NotRequired[str]
    pid: NotRequired[str]
    serial_number: NotRequired[str]
    status: str
    system_power: NotRequired[str]
    poe_power: NotRequired[str]
    watts: NotRequired[int]
    capacity_watts: NotRequired[int]
    fan_state_0: NotRequired[str]
    fan_state_1: NotRequired[str]


class FanTrayEntry(TypedDict):
    """Schema for a single fan tray entry."""

    status: str
    fan_state_0: NotRequired[str]
    fan_state_1: NotRequired[str]


class SwitchPowerDetail(TypedDict):
    """Schema for power detail of a single switch."""

    power_supplies: NotRequired[dict[SupplyLabel, PowerSupplyEntry]]
    fan_trays: NotRequired[dict[FanTrayLabel, FanTrayEntry]]


class PowerModuleEntry(TypedDict):
    """Mode and capacity of a router's power module."""

    configured_mode: NotRequired[str]
    current_runtime_state_same: NotRequired[str]
    total_power_available_watts: NotRequired[int]


class PowerSummaryEntry(TypedDict):
    """Watts of one row of the power summary."""

    used_watts: NotRequired[int]
    allocated_watts: NotRequired[int]
    consumed_watts: NotRequired[int]
    maximum_available_watts: int


class ShowPowerDetailResult(SwitchPowerDetail):
    """Schema for 'show power' and 'show power detail' parsed output."""

    configuration_mode: NotRequired[str]
    operating_state: NotRequired[str]
    redundant_power_watts: NotRequired[int]
    active_power_supplies: NotRequired[int]
    available_power_supplies: NotRequired[int]
    power_summary: NotRequired[dict[PowerUse, PowerSummaryEntry]]
    power_modules: NotRequired[dict[PowerModule, PowerModuleEntry]]
    switches: NotRequired[dict[SwitchNumber, SwitchPowerDetail]]


_COMMAND_LINE = re.compile(r"^show power(?: detail)?$", re.IGNORECASE)
_SWITCH_HEADER = re.compile(r"^Switch:\s*(?P<switch_id>\d+)\s*$")

# PS1     C9K-PWR-1500WAC-R     ac    1500 W    active     good  n.a.
_PS_ROW = re.compile(
    r"^(?P<name>PS\d+)\s+"
    r"(?P<model>\S+)\s+"
    r"(?P<type>\S+)\s+"
    r"(?P<capacity>\S+(?:\s+W)?)\s+"
    r"(?P<status>\S+)\s+"
    r"(?P<fan0>\S+)\s+"
    r"(?P<fan1>\S+)\s*$"
)

# FT1     active      good  good
_FT_ROW = re.compile(
    r"^(?P<name>FT\d+)\s+"
    r"(?P<status>\S+)\s+"
    r"(?P<fan0>\S+)\s+"
    r"(?P<fan1>\S+)\s*$"
)

_CONFIGURATION_MODE = re.compile(r"PS (?:Current )?Configuration Mode\s*:\s*(.+)")
_OPERATING_STATE = re.compile(r"PS (?:Current )?Operating State\s*:\s*(.+)", re.I)
_REDUNDANT_POWER = re.compile(r"Redundant Power\s*:\s*(\d+)")
_ACTIVE_SUPPLIES = re.compile(r"Power supplies currently active\s*:\s*(\d+)")
_AVAILABLE_SUPPLIES = re.compile(r"Power supplies currently available\s*:\s*(\d+)")

# (in Watts)    Allocated  Consumed   Available
#  (in Watts)    Used    Available
_SUMMARY_HEADING = re.compile(r"\(in Watts\)\s+(Allocated\s+Consumed|Used)\s+Available")
# System Power   0          660        0
_SUMMARY_ROW = re.compile(r"(System Power|POE Power|Total)((?:\s+\d+){2,3})")

# 1A  PWR-C1-1100WAC-P    XXXXXXXXXXX  OK              Good     Good     1100
_STACK_TABLE = re.compile(r"SW\s+PID\s+Serial#\s+Status\s+Sys Pwr\s+PoE Pwr\s+Watts")

# Main PSU :
#     Configured Mode : N/A
#     Total power available : 0 Watts
_MODULE_HEADING = re.compile(r"(Main PSU|POE Module)\s*:")
_MODULE_FIELD = re.compile(
    r"(Configured Mode|Current runtime state same)\s*:\s*(\S.*)"
    r"|Total power available\s*:\s*(\d+) Watts"
)

_CAPACITY_PATTERN = re.compile(r"^(?P<watts>\d+)\s*W?$")


def _normalize_fan_state(value: str) -> str | None:
    """Return fan state or None if it is a sentinel value."""
    value = value.strip()
    if value in ("n.a.", "N/A", "--", ""):
        return None
    return value


def _parse_capacity(raw: str) -> int | None:
    """Parse capacity string, returning watts as int or None if unavailable."""
    raw = raw.strip()
    if raw in ("n.a.", "N/A", "--", ""):
        return None
    match = _CAPACITY_PATTERN.match(raw)
    if match:
        return int(match.group("watts"))
    return None


def _parse_ps_row(match: re.Match[str]) -> tuple[str, PowerSupplyEntry]:
    """Build a PowerSupplyEntry from a power supply regex match."""
    entry: PowerSupplyEntry = {
        "model_no": match.group("model"),
        "type": match.group("type"),
        "status": match.group("status"),
    }
    capacity = _parse_capacity(match.group("capacity"))
    if capacity is not None:
        entry["capacity_watts"] = capacity
    fan0 = _normalize_fan_state(match.group("fan0"))
    if fan0 is not None:
        entry["fan_state_0"] = fan0
    fan1 = _normalize_fan_state(match.group("fan1"))
    if fan1 is not None:
        entry["fan_state_1"] = fan1
    return match.group("name"), entry


def _parse_ft_row(match: re.Match[str]) -> tuple[str, FanTrayEntry]:
    """Build a FanTrayEntry from a fan tray regex match."""
    entry: FanTrayEntry = {
        "status": match.group("status"),
    }
    fan0 = _normalize_fan_state(match.group("fan0"))
    if fan0 is not None:
        entry["fan_state_0"] = fan0
    fan1 = _normalize_fan_state(match.group("fan1"))
    if fan1 is not None:
        entry["fan_state_1"] = fan1
    return match.group("name"), entry


def _parse_redundancy(line: str, result: ShowPowerDetailResult) -> bool:
    """Read a redundancy or supply count line. Returns False for another line."""
    if m := _CONFIGURATION_MODE.fullmatch(line):
        result["configuration_mode"] = m[1]
    elif m := _OPERATING_STATE.fullmatch(line):
        result["operating_state"] = m[1]
    elif m := _REDUNDANT_POWER.fullmatch(line):
        result["redundant_power_watts"] = int(m[1])
    elif m := _ACTIVE_SUPPLIES.fullmatch(line):
        result["active_power_supplies"] = int(m[1])
    elif m := _AVAILABLE_SUPPLIES.fullmatch(line):
        result["available_power_supplies"] = int(m[1])
    else:
        return False
    return True


def _parse_summary(lines: list[str]) -> dict[str, PowerSummaryEntry]:
    """Read the rows under the power summary heading."""
    summary: dict[str, PowerSummaryEntry] = {}
    columns = 0
    for line in lines:
        if m := _SUMMARY_HEADING.fullmatch(line):
            columns = len(m[1].split()) + 1
        elif columns and (m := _SUMMARY_ROW.fullmatch(line)):
            watts = [int(value) for value in m[2].split()]
            if len(watts) != columns:
                msg = f"Unreadable power summary row: {line}"
                raise ValueError(msg)
            entry = PowerSummaryEntry(maximum_available_watts=watts[-1])
            if columns == 2:
                entry["used_watts"] = watts[0]
            else:
                entry["allocated_watts"], entry["consumed_watts"] = watts[:2]
            summary[m[1]] = entry
    return summary


def _parse_stack_table(lines: list[str]) -> dict[str, SwitchPowerDetail]:
    """Read the supply table that names the switch and slot of each row.

    `show environment all` prints the same table.
    """
    switches: dict[str, Any] = {}
    in_table = False
    for line in lines:
        if _STACK_TABLE.fullmatch(line):
            in_table = True
        elif in_table and not line:
            break
        elif in_table and line.strip("- "):
            if m := _STACK_ROW.match(line):
                _apply_ps_row(m, switches)
            elif m := _PS_NOT_PRESENT.match(line):
                _apply_ps_not_present(m, switches)
            else:
                msg = f"Unreadable power supply row: {line}"
                raise ValueError(msg)
    return switches


def _parse_modules(lines: list[str]) -> dict[str, PowerModuleEntry]:
    """Read the power modules of a router."""
    modules: dict[str, dict[str, str | int]] = {}
    entry: dict[str, str | int] | None = None
    for line in lines:
        if m := _MODULE_HEADING.fullmatch(line):
            entry = modules.setdefault(m[1], {})
        elif not line:
            entry = None
        elif entry is not None:
            m = _MODULE_FIELD.fullmatch(line)
            if not m:
                msg = f"Unreadable power module line: {line}"
                raise ValueError(msg)
            if m[3]:
                entry["total_power_available_watts"] = int(m[3])
            elif m[2] != "N/A":
                entry[m[1].lower().replace(" ", "_")] = m[2]
    return cast(dict[str, PowerModuleEntry], modules)


def _parse_tables(lines: list[str], result: ShowPowerDetailResult) -> None:
    if modules := _parse_modules(lines):
        result["power_modules"] = modules
    if switches := _parse_stack_table(lines):
        result["switches"] = switches
    if summary := _parse_summary(lines):
        result["power_summary"] = summary


@register(OS.CISCO_IOSXE, "show power")
@register(OS.CISCO_IOSXE, "show power detail")
class ShowPowerDetailParser(
    BaseParser[ShowPowerDetailResult, "ShowPowerDetailResultWithNulls"]
):
    """Parser for 'show power' and 'show power detail' commands.

    Example output::

        Switch:1
        Power                                                    Fan States
        Supply  Model No              Type  Capacity  Status     0     1
        PS1     C9K-PWR-1500WAC-R     ac    1500 W    active     good  n.a.
        Fan                 Fan States
        Tray    Status      0     1
        FT1     active      good  good
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowPowerDetailResult:
        """Parse 'show power' or 'show power detail' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Power supplies and fan trays grouped by switch when headings are present,
            with the redundancy state and power summary.

        Raises:
            ValueError: If no power data is found or a row can't be read.
        """
        result = ShowPowerDetailResult()
        section: SwitchPowerDetail = result
        lines = [line.strip() for line in output.splitlines()]
        _parse_tables(lines, result)

        for line in lines:
            if not line or _COMMAND_LINE.match(line) or _parse_redundancy(line, result):
                continue

            if m := _SWITCH_HEADER.match(line):
                section = result.setdefault("switches", {}).setdefault(
                    m.group("switch_id"), SwitchPowerDetail()
                )
            elif line.startswith("Supply "):
                section.setdefault("power_supplies", {})
            elif line.startswith("Tray "):
                section.setdefault("fan_trays", {})
            elif m := _PS_ROW.match(line):
                name, entry = _parse_ps_row(m)
                section.setdefault("power_supplies", {})[name] = entry
            elif m := _FT_ROW.match(line):
                name, entry = _parse_ft_row(m)
                section.setdefault("fan_trays", {})[name] = entry

        if not any(result.values()):
            msg = "No power supply or fan tray entries found in output"
            raise ValueError(msg)

        return result
