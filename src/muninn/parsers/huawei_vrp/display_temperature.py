"""Parse Huawei VRP 'display temperature' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import blocks, columns, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_temperature import (
        DisplayTemperatureResultWithNulls,
    )

SlotId = Annotated[str, SchemaDoc("Temperature report slot ID.")]
Pcb = Annotated[str, SchemaDoc("PCB name.")]
Bus = Annotated[str, SchemaDoc("I2C bus number.")]
Address = Annotated[str, SchemaDoc("I2C address.")]
Channel = Annotated[str, SchemaDoc("Sensor channel.")]


class Sensor(TypedDict, total=False):
    """Sensor state, thresholds and measured temperature in Celsius."""

    status: str
    minor_c: int
    major_c: int
    fatal_c: int
    adj_speed_tmin_c: int
    adj_speed_tmax_c: int
    temperature_c: int


class Slot(TypedDict, total=False):
    """Board identity and sensor readings, if reported."""

    board: str
    sensors: dict[Pcb, dict[Bus, dict[Address, dict[Channel, Sensor]]]]


class DisplayTemperatureResult(TypedDict):
    """Temperature reports by slot."""

    slots: dict[SlotId, Slot]


_COLUMNS = (
    "minor_c",
    "major_c",
    "fatal_c",
    "adj_speed_tmin_c",
    "adj_speed_tmax_c",
    "temperature_c",
)


def _add_sensor(slot: Slot, line: str, heading: str) -> None:
    parts = line.split()
    if len(parts) < 11:
        # Adj_speed spans two equal-width threshold columns.
        parts = columns(line, heading.replace("Adj_speed", "TMin Tmax"))
    if len(parts) != 11 or not all(x.isdecimal() for x in parts[1:4]):
        raise ValueError(f"Invalid sensor row: {line}")
    pcb, bus, address, channel, status, *readings = parts
    data: dict[str, str | int] = {}
    if populated(status):
        data["status"] = status
    for key, value in zip(_COLUMNS, readings, strict=True):
        if populated(value):
            if not re.fullmatch(r"-?\d+", value):
                raise ValueError(f"Invalid sensor value: {line}")
            data[key] = int(value)
    buses = slot.setdefault("sensors", {}).setdefault(pcb, {})
    channels = buses.setdefault(bus, {}).setdefault(address, {})
    insert(channels, channel, cast(Sensor, data), line)


@register(OS.HUAWEI_VRP, "display temperature")
class DisplayTemperatureParser(
    BaseParser[DisplayTemperatureResult, "DisplayTemperatureResultWithNulls"]
):
    """Parse 'display temperature'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> DisplayTemperatureResult:
        """Read the reported temperature data."""
        slots: dict[str, Slot] = {}
        for header, rows in blocks(
            lines(output), re.compile(r"SlotID(\d+)\s*:( No temp sensors\.)?")
        ):
            slot = Slot()
            insert(slots, header[1], slot, header[0])
            if header[2]:
                slot["sensors"] = {}
            if not rows:
                continue
            board = re.fullmatch(r"(.+), Unit:C, Slot(?:ID)?(\d+)", rows[0])
            if not board or board[2] != header[1] or header[2]:
                raise ValueError(f"Invalid temperature board: {rows[0]}")
            slot["board"] = board[1]
            heading = " ".join(" ".join(rows[1:3]).split())
            if (
                heading != "PCB I2C Addr Chl Status Minor Major Fatal Adj_speed Temp "
                "TMin Tmax (C)"
            ):
                raise ValueError(f"Invalid sensor heading: {heading}")
            for row in rows[3:]:
                _add_sensor(slot, row, rows[1])
        return {"slots": slots}
