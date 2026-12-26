"""Parse IOS-XE slot sensor readings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._evpn import table_rows
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    is_placeholder,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_slot_sensor_all import (
        ShowPlatformHardwareSlotSensorAllResultWithNulls,
    )

SensorId = Annotated[str, SchemaDoc("Sensor ID.")]
PollTime = Annotated[str, SchemaDoc("Last poll time for the sensor.")]


class Reading(TypedDict):
    """Sensor data in the printed unit or without a unit."""

    data: NotRequired[int]
    data_mv: NotRequired[int]
    data_ma: NotRequired[int]
    data_c: NotRequired[int]


class SensorEntry(TypedDict):
    """Polls for a single sensor ID."""

    name: str
    polls: dict[PollTime, Reading]


class ShowPlatformHardwareSlotSensorAllResult(TypedDict):
    """Sensor registration and producer or consumer readings."""

    registration: NotRequired[str]
    sensors: dict[SensorId, SensorEntry]


_POLL = r"(?:(mV|mA|C)\s+)?(\d+:\d+:\d+)"
_ROW = re.compile(rf"(.+?)\s+(\d+)\s+(-?\d+|{PLACEHOLDER})\s+{_POLL}")


def _sensor_row(line: str, start: int) -> re.Match[str]:
    # A sensor name can end in a number. Use the ID column to distinguish
    # a missing reading from a unitless reading with a shorter name.
    if match := re.fullmatch(rf"(\d+)\s+{_POLL}", line[start:]):
        line = f"{line[:start]} {match[1]} - {line[start + match.end(1) :]}"
    elif not line[:start].endswith(" ") and re.match(r"\d+\s", line[start:]):
        line = line[:start] + " " + line[start:]
    if not (row := _ROW.fullmatch(line)):
        raise ValueError(f"Invalid sensor reading: {line}")
    return row


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware slot (?P<slot>[A-Za-z0-9/]+) sensor consumer all",
    doc_template="show platform hardware slot <slot> sensor consumer all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware slot (?P<slot>[A-Za-z0-9/]+) sensor producer all",
    doc_template="show platform hardware slot <slot> sensor producer all",
)
class ShowPlatformHardwareSlotSensorAllParser(
    BaseParser[
        ShowPlatformHardwareSlotSensorAllResult,
        "ShowPlatformHardwareSlotSensorAllResultWithNulls",
    ]
):
    """Parse slot sensor readings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareSlotSensorAllResult:
        """Read slot sensor readings."""
        lines = cli_lines(output, aligned=True)
        if not lines or not (
            registration := re.fullmatch(r"Registration:\s*(.+)", lines[0])
        ):
            raise ValueError(f"Expected sensor registration: {lines[:1]}")
        if len(lines) < 2 or lines[1].split() != "Name Id Data Last Poll".split():
            raise ValueError(f"Expected sensor columns: {lines[1:2]}")
        sensors: dict[str, SensorEntry] = {}
        start = lines[1].index("Id")
        for line in table_rows(iter(lines[2:]), start):
            name, sensor_id, value, unit, time = _sensor_row(line, start).groups()
            sensor = sensors.setdefault(sensor_id, SensorEntry(name=name, polls={}))
            if sensor["name"] != name:
                raise ValueError(f"Inconsistent sensor name: {line}")
            reading = Reading()
            if not is_placeholder(value):
                field = "data_" + unit.lower() if unit else "data"
                cast(dict[str, int], reading)[field] = int(value)
            add(sensor["polls"], time, reading, line)
        if not sensors:
            raise ValueError("Missing sensor readings")
        result = ShowPlatformHardwareSlotSensorAllResult(sensors=sensors)
        if not is_placeholder(registration[1]):
            result["registration"] = registration[1]
        return result
