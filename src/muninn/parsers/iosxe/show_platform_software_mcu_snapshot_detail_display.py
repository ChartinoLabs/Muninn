"""Parse IOS-XE MCU snapshot details."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import (
    add,
    cli_lines,
    counter_value,
    is_placeholder,
    labeled_fields,
    number_fields,
)
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_mcu_snapshot_detail_display import (
        ShowMcuSnapshotDetailResultWithNulls,
    )

Register = Annotated[str, SchemaDoc("Load shed register name.")]
Counter = Annotated[str, SchemaDoc("Communication counter label.")]


class LoadShed(TypedDict, total=False):
    """Load shed index, wrap indicator, and diagnostic."""

    top: int
    wrap_around: int
    message: str
    data: str


class Manufacturing(TypedDict, total=False):
    """Manufacturing configuration and power limits."""

    acmy_cfg0: str
    acmy_cfg1: str
    acmy_cfg2: str
    acmy_cfg3: str
    acmy_cfg4: str
    acmy_cfg5: str
    stackable: str
    min_pwr_switch: int
    max_pwr_switch: int
    mac_address: str


class UserConfig(TypedDict, total=False):
    """User power and load shed settings."""

    lo_poe_load_shed_priority: int
    hi_poe_load_shed_priority: int
    switch_load_shed_priority: int
    lanbase: int
    power_stack_mode: str
    port_a_disable: int
    port_b_disable: int


class ShowMcuSnapshotDetailResult(TypedDict):
    """Power, configuration, communication, and register data."""

    fast_poe_power_budget: NotRequired[int]
    load_shed_info: NotRequired[LoadShed]
    manufacturing_config: NotRequired[Manufacturing]
    user_config: NotRequired[UserConfig]
    red_earth_data: NotRequired[dict[Counter, int]]
    i2c_data: NotRequired[dict[Counter, int]]
    load_shed_registers: NotRequired[dict[Register, str]]
    data: NotRequired[list[str]]


_MANUFACTURING = {f"acmy_cfg{i}": f"acmy_cfg{i}" for i in range(6)} | {
    "stackable": "stackable",
    "min_pwr_switch": "min_pwr_switch",
    "max_pwr_switch": "max_pwr_switch",
    "mac address": "mac_address",
}
_USER: dict[str, str] = {
    label: label.lower().replace(" ", "_")
    for label in (
        "Lo POE load shed priority",
        "Hi POE load shed priority",
        "Switch load shed priority",
        "Lanbase",
        "Power stack mode",
        "Port A disable",
        "Port B disable",
    )
}


def _load_shed(lines: Lines) -> LoadShed:
    row = lines.expect(rf"TOP:\s*{NUMBER},\s*wrap around\s*:\s*{NUMBER}")
    shed = cast(LoadShed, number_fields(row, "top", "wrap_around"))
    if msg := lines.take("Got invalid load shed info"):
        shed["message"] = msg[0]
        shed["data"] = lines.expect(r"0x[\da-fA-F]+")[0]
    return shed


def _rows(lines: Lines) -> list[str]:
    rows = []
    while row := lines.take(r"[^:]+:\s*.*"):
        rows.append(row[0])
    return rows


def _counters(lines: Lines) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in _rows(lines):
        label, _, value = line.partition(":")
        if (count := counter_value(value.strip(), line)) is not None:
            add(result, label.strip(), count, line)
    return result


def _registers(lines: Lines) -> dict[str, str]:
    registers: dict[str, str] = {}
    while row := lines.take(rf"(.+ Reg)\s*:\s*(0x[\da-fA-F]+|{PLACEHOLDER})"):
        if not is_placeholder(row[2]):
            add(registers, row[1], row[2], row[0])
    return registers


@register(
    OS.CISCO_IOSXE,
    r"show platform software mcu switch (?P<switch>\d+) "
    r"(?P<processor>\S+) snapshot_detail display",
    doc_template=(
        "show platform software mcu switch <switch> <processor> snapshot_detail display"
    ),
)
class ShowMcuSnapshotDetailParser(
    BaseParser[ShowMcuSnapshotDetailResult, "ShowMcuSnapshotDetailResultWithNulls"]
):
    """Parse MCU snapshot details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowMcuSnapshotDetailResult:
        """Read MCU snapshot details."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowMcuSnapshotDetailResult()
        if (budget := lines.number(r"Fast PoE power budget:\s*(.+)")) is not None:
            result["fast_poe_power_budget"] = budget
        if lines.take("Load Shed info:"):
            result["load_shed_info"] = _load_shed(lines)
        lines.expect("MCU Snapshot Data:")
        if lines.take("Manufacturing Config"):
            result["manufacturing_config"] = cast(
                Manufacturing,
                labeled_fields(
                    _rows(lines), _MANUFACTURING, {"min_pwr_switch", "max_pwr_switch"}
                ),
            )
        if lines.take("User Config"):
            result["user_config"] = cast(
                UserConfig,
                labeled_fields(
                    _rows(lines), _USER, set(_USER.values()) - {"power_stack_mode"}
                ),
            )
        if lines.take("Red Earth data"):
            result["red_earth_data"] = _counters(lines)
        if lines.take("I2C data"):
            result["i2c_data"] = _counters(lines)
        if lines.take("Load Shed Registers"):
            result["load_shed_registers"] = _registers(lines)
        while row := lines.take(r"0x[\da-fA-F]{2}(?:\s+0x[\da-fA-F]{2})*"):
            result.setdefault("data", []).extend(row[0].split())
        lines.finish()
        if not result:
            raise ValueError("Missing MCU snapshot")
        return result
