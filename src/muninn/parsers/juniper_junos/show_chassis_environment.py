"""Parser for 'show chassis environment' on Juniper Junos."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

from ._chassis import (
    PLACEHOLDER,
    TEMPERATURE,
    Temperature,
    check_new,
    lines,
    present,
    set_temperature,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_environment import (
        ShowChassisEnvironmentResultWithNulls,
    )


SensorClass = Annotated[str, SchemaDoc("Class of environmental sensor.")]


class Sensor(Temperature):
    """Status and measurement in the reported units."""

    status: NotRequired[str]
    speed_rpm: NotRequired[int]


class ShowChassisEnvironmentResult(TypedDict):
    """Sensor readings by class and item."""

    classes: dict[SensorClass, dict[SensorName, Sensor]]


def _sensor_rows(rows: list[str], status: int) -> Iterator[str]:
    # A long item can push the status onto the next line.
    i = 1
    while i < len(rows):
        row = rows[i]
        i += 1
        if len(row) >= status and i < len(rows) and not rows[i][:status].strip():
            row += "  " + rows[i][status:]
            i += 1
        yield row


def _sensor(row: str, start: int, status: int, measurement: int) -> tuple[str, Sensor]:
    name = row[start:status].strip()
    # Some names overrun the item column and retain a gap before the status.
    if "  " not in name and (long := re.match(r"(.+?)  +(?=\S)", row[start:])):
        if long.end(1) > status - start and not re.match(
            r"\S+ (?:degrees C|RPM)", row[start + long.end() :]
        ):
            name = long[1]
            measurement += start + long.end() - status
            status = start + long.end()
    columns = row[status:]
    if not name or not columns.strip():
        raise ValueError(f"Invalid environmental sensor: {row}")
    # A full item may touch the status. A blank status must not absorb a reading.
    if row[status:measurement].strip():
        parts = re.split(
            r"\s{2,}|\s+(?=\S+ (?:degrees C|RPM))", columns.strip(), maxsplit=1
        )
        state, value = parts[0], parts[1] if len(parts) > 1 else ""
    else:
        state, value = "", columns.strip()
    entry: Sensor = {}
    if present(state):
        entry["status"] = state
    if present(value):
        if temp := re.fullmatch(TEMPERATURE, value):
            set_temperature(entry, temp[1], temp[2])
        elif speed := re.fullmatch(rf"(\d+|{PLACEHOLDER}) RPM", value):
            if present(speed[1]):
                entry["speed_rpm"] = int(speed[1])
        else:
            raise ValueError(f"Invalid measurement: {row}")
    return name, entry


@register(OS.JUNIPER_JUNOS, "show chassis environment")
class ShowChassisEnvironmentParser(
    BaseParser[ShowChassisEnvironmentResult, "ShowChassisEnvironmentResultWithNulls"]
):
    """Parse 'show chassis environment' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowChassisEnvironmentResult:
        """Parse the CLI output."""
        rows = lines(output, cls.command)
        if not rows or " ".join(rows[0].split()) != "Class Item Status Measurement":
            raise ValueError("Missing environment table")
        start = rows[0].index("Item")
        status = rows[0].index("Status")
        measurement = rows[0].index("Measurement")
        classes: dict[str, dict[str, Sensor]] = {}
        sensors = None
        for row in _sensor_rows(rows, status):
            if category := row[:start].strip():
                sensors = classes.setdefault(category, {})
            if sensors is None:
                raise ValueError(f"Missing sensor class: {row}")
            name, sensor = _sensor(row, start, status, measurement)
            check_new(sensors, name, row)
            sensors[name] = sensor
        if not classes:
            raise ValueError("No environmental readings")
        return {"classes": classes}
