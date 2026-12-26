"""Parser for 'show chassis environment <component>' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

from ._chassis import (
    PLACEHOLDER,
    TEMPERATURE,
    ComponentName,
    Temperature,
    blocks,
    check_new,
    columns_at,
    lines,
    present,
    set_temperature,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_environment_component import (
        ShowChassisEnvironmentComponentResultWithNulls,
    )


FeedName = Annotated[str, SchemaDoc("DC input feed name.")]
RailName = Annotated[
    str, SchemaDoc("Power rail label, including any PFE or RE qualifier.")
]


class DcReading(TypedDict):
    """Electrical measurements for one feed or output."""

    voltage_v: NotRequired[float]
    current_a: NotRequired[float]
    power_w: NotRequired[float]
    load_percent: NotRequired[float]


class Component(TypedDict):
    """Environmental status of an individual chassis component."""

    state: NotRequired[str]
    temperature_status: NotRequired[str]
    temperatures: NotRequired[dict[SensorName, Temperature]]
    power_status: NotRequired[str]
    power_number: NotRequired[str]
    voltages_mv: NotRequired[dict[RailName, int]]
    i2c_slave_revision: NotRequired[int]
    bus_revision: NotRequired[int]
    fpga_revision: NotRequired[int]
    dc_input: NotRequired[dict[FeedName, DcReading]]
    dc_output: NotRequired[DcReading]
    hours_used: NotRequired[int]


class ShowChassisEnvironmentComponentResult(TypedDict):
    """Status by printed component name."""

    components: dict[ComponentName, Component]


_TEMP = re.compile(
    rf"(?:Temperature (.+?)|(.+?) Temperature)\s+(?:{TEMPERATURE}|{PLACEHOLDER})"
)
_RAIL = re.compile(rf"(\d+\.\d+ V(?: \S+(?: \d+)?)?)\s{{2,}}(?:(\S+) mV|{PLACEHOLDER})")
_FIELDS = {
    "State": "state",
    "Temperature": "temperature_status",
    "I2C Slave Revision": "i2c_slave_revision",
    "Bus Revision": "bus_revision",
    "FPGA Revision": "fpga_revision",
    "Hours Used": "hours_used",
}
_INPUT = "DC Input Feed Voltage(V) Current(A) Power(W)"
_OUTPUT = "DC Output Voltage(V) Current(A) Power(W) Load(%)"


def _reading(row: str, columns: list[int], *, output: bool) -> DcReading:
    fields = ["voltage_v", "current_a", "power_w"]
    if output:
        fields.append("load_percent")
    values = row.split()
    if not output:
        if row[: columns[0]].strip() != values.pop(0):
            raise ValueError(f"Invalid DC feed: {row}")
    if len(values) != len(fields):
        if len(row) <= columns[0] or (output and row[: columns[0]].strip()):
            raise ValueError(f"Invalid DC reading: {row}")
        values = columns_at(row, columns)
    try:
        return cast(
            DcReading,
            {
                key: float(value)
                for key, value in zip(fields, values, strict=True)
                if present(value)
            },
        )
    except ValueError as exc:
        raise ValueError(f"Invalid DC reading: {row}") from exc


def _scalar(entry: Component, row: str) -> None:
    data = cast(dict[str, object], entry)
    parts = re.split(r"\s{2,}", row, maxsplit=1)
    if len(parts) != 2 or parts[0] not in _FIELDS:
        raise ValueError(f"Invalid component detail: {row}")
    key, value = _FIELDS[parts[0]], parts[1]
    check_new(data, key, row)
    if not present(value):
        return
    if key in {"state", "temperature_status"}:
        data[key] = value
    elif value.isdigit():
        data[key] = int(value)
    else:
        raise ValueError(f"Invalid component counter: {row}")


def _power(entry: Component, row: str) -> None:
    if match := _RAIL.fullmatch(row):
        if not match[2] or not present(match[2]):
            return
        if not match[2].isdigit():
            raise ValueError(f"Invalid voltage: {row}")
        rails = entry.setdefault("voltages_mv", {})
        check_new(rails, match[1], row)
        rails[match[1]] = int(match[2])
    elif row != "Power":
        value = row.split(maxsplit=1)[1]
        if value.isdigit():
            check_new(entry, "power_number", row)
            entry["power_number"] = value
        elif present(value):
            check_new(entry, "power_status", row)
            entry["power_status"] = value


def _component(name: str, rows: list[str]) -> Component:
    entry: Component = {}
    section = ""
    columns: list[int] = []
    for raw in rows:
        row = raw.strip()
        header = " ".join(row.split())
        if header in {_INPUT, _OUTPUT} or re.fullmatch(r"Power(?:\s+.+)?", row):
            section = header
            if section.startswith("Power"):
                _power(entry, row)
            else:
                columns = [raw.index(label) for label in header.split()[2:]]
        elif match := _TEMP.fullmatch(row):
            temps = entry.setdefault("temperatures", {})
            sensor = match[1] or match[2]
            check_new(temps, sensor, row)
            temps[sensor] = Temperature()
            set_temperature(temps[sensor], match[3] or "", match[4] or "")
        elif section.startswith("Power") and _RAIL.fullmatch(row):
            _power(entry, row)
        elif re.split(r"\s{2,}", row, maxsplit=1)[0] in _FIELDS:
            section = ""
            _scalar(entry, row)
        elif section == _INPUT:
            feed = row.split()[0]
            inputs = entry.setdefault("dc_input", {})
            check_new(inputs, feed, row)
            inputs[feed] = _reading(raw, columns[1:], output=False)
        elif section == _OUTPUT:
            check_new(entry, "dc_output", row)
            entry["dc_output"] = _reading(raw, columns, output=True)
        else:
            raise ValueError(f"Invalid component row: {row}")
    if not rows:
        raise ValueError(f"Missing component details: {name}")
    return entry


@register(OS.JUNIPER_JUNOS, "show chassis environment routing-engine")
@register(OS.JUNIPER_JUNOS, "show chassis environment fpc")
@register(
    OS.JUNIPER_JUNOS,
    r"show chassis environment (?P<component>[\w-]+)",
    doc_template="show chassis environment <component>",
)
class ShowChassisEnvironmentComponentParser(
    BaseParser[
        ShowChassisEnvironmentComponentResult,
        "ShowChassisEnvironmentComponentResultWithNulls",
    ]
):
    """Parse 'show chassis environment <component>' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowChassisEnvironmentComponentResult:
        """Parse the CLI output."""
        rows = lines(output, r"show chassis environment \S+")
        groups = blocks(rows, r"(.+ \d+) status:", keep_indent=True)
        return {
            "components": {
                name: _component(name, rows) for name, rows in groups.items()
            }
        }
