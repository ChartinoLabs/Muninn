"""Parse IOS-XE onboard temperature and voltage sensor summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

from ._routing import add
from ._security import NUMBER, PLACEHOLDER, Lines, has_value, report_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_rp_temperature import (
        ShowLoggingOnboardRpTemperatureResultWithNulls,
    )


Timestamp = Annotated[str, SchemaDoc("Date and time of an onboard sensor sample.")]


class Sensor(TypedDict):
    """Reported range and maximum sensor reading."""

    id: NotRequired[str]
    normal_minimum: NotRequired[int]
    normal_maximum: NotRequired[int]
    maximum_sensor_value: NotRequired[int]
    maximum_sensor_value_volts: NotRequired[int]


class ShowLoggingOnboardRpTemperatureResult(TypedDict):
    """Onboard sensor summary for the indicated feature."""

    feature: str
    number_of_sensors: NotRequired[int]
    sensors: dict[SensorName, Sensor]
    historical_data: NotRequired[bool]
    sensor_voltage_volts: NotRequired[int]
    continuous: NotRequired[dict[Timestamp, dict[SensorName, int]]]


_SENSORS = r"logging onboard rp (?P<rp>[^\s|]+) (?P<feature>temperature|voltage)"
_COMMAND = "show " + _SENSORS
_DETAIL = _COMMAND + r" (?P<detail>detail)"
_COLUMNS = r"Sensor\s+ID\s+Normal Range\s+Maximum Sensor Value( \(Volts\))?"
_VALUE = rf"(?:(-?\d+)|{PLACEHOLDER})"
_ROW = rf"(.+?)\s+{NUMBER}\s+{_VALUE}\s+-\s+{_VALUE}(?:\s+{_VALUE})?"


def _aligned(text: str, header: str) -> str:
    """Keep blank cells and a full-width sensor name in their printed columns."""
    start, low, high = (header.index(label) for label in ("ID", "Normal", "Maximum"))
    name = text[:start].strip()
    sensor_id = text[start:low].strip() or "-"
    limits = text[low:high].strip()
    if not has_value(limits):
        limits = "- - -"
    elif re.fullmatch(rf"-\s+{_VALUE}", limits):
        limits = "- " + limits
    elif re.fullmatch(rf"{_VALUE}\s+-", limits):
        limits += " -"
    return f"{name} {sensor_id} {limits} {text[high:]}".strip()


def _sensor_row(lines: Lines, header: str) -> re.Match[str]:
    text = lines.rows.popleft()
    start = header.index("ID")
    if lines.rows and lines.next_line.startswith(" " * start):
        text += " " + lines.rows.popleft().strip()
    elif len(text) > start:
        if row := re.fullmatch(_ROW, _aligned(text, header)):
            return row
    row = re.fullmatch(_ROW, text)
    if not row:
        raise ValueError(f"Invalid sensor reading: {text}")
    return row


def _sensors(lines: Lines, header: re.Match[str]) -> dict[str, Sensor]:
    sensors: dict[str, Sensor] = {}
    while lines.rows and not re.fullmatch(SEPARATOR_DASH, lines.next_line):
        row = _sensor_row(lines, header[0])
        sensor: Sensor = {}
        if row[2]:
            sensor["id"] = row[2]
        if row[3]:
            sensor["normal_minimum"] = int(row[3])
        if row[4]:
            sensor["normal_maximum"] = int(row[4])
        if row[5]:
            if header[1]:
                sensor["maximum_sensor_value_volts"] = int(row[5])
            else:
                sensor["maximum_sensor_value"] = int(row[5])
        add(sensors, row[1], sensor, row[0])
    if not sensors:
        raise ValueError(f"Missing sensor readings at {lines.next_line}")
    return sensors


def _sample(names: dict[str, str], row: re.Match[str]) -> dict[str, int]:
    cells = row[2].split()
    if len(cells) < len(names) and len(row[2]) <= 4 * len(names):
        # Right-aligned four-character columns can include missing readings.
        cells = [row[2][i : i + 4].strip() for i in range(0, len(names) * 4, 4)]
    if len(cells) != len(names) or any(
        v and not re.fullmatch(_VALUE, v) for v in cells
    ):
        raise ValueError(f"Invalid sensor sample: {row[0]}")
    return {k: int(v) for k, v in zip(names, cells, strict=True) if has_value(v)}


def _continuous(lines: Lines, result: ShowLoggingOnboardRpTemperatureResult) -> None:
    lines.expect("VOLTAGE CONTINUOUS INFORMATION")
    lines.expect(SEPARATOR_DASH)
    lines.expect(r"Sensor\s+ID")
    lines.expect(SEPARATOR_DASH)
    names: dict[str, str] = {}
    while row := lines.take(r"(.+?)\s+(\d+)"):
        if result["sensors"].get(row[1], {}).get("id") != row[2]:
            raise ValueError(f"Inconsistent sensor ID: {row[0]}")
        add(names, row[1], row[2], row[0])
    lines.expect(SEPARATOR_DASH)
    volts = lines.expect(r"\s*Time Stamp\s+\|\s+Sensor Voltage (\d+)V")
    result["sensor_voltage_volts"] = int(volts[1])
    lines.expect(r"MM/DD/YYYY HH:MM:SS\s+\|\s+Sensor Value")
    lines.expect(SEPARATOR_DASH)
    samples: dict[str, dict[str, int]] = {}
    while row := lines.take(r"(\d+/\d+/\d+ \d+:\d+:\d+)(\s+.+)"):
        add(samples, row[1], _sample(names, row), row[0])
    lines.expect(SEPARATOR_DASH)
    if not samples:
        raise ValueError("Missing voltage samples")
    result["continuous"] = samples


@register(
    OS.CISCO_IOSXE,
    _DETAIL,
    doc_template="show logging onboard rp <rp> <feature> <detail>",
)
@register(
    OS.CISCO_IOSXE, _COMMAND, doc_template="show logging onboard rp <rp> <feature>"
)
class ShowLoggingOnboardRpTemperatureParser(
    BaseParser[
        ShowLoggingOnboardRpTemperatureResult,
        "ShowLoggingOnboardRpTemperatureResultWithNulls",
    ]
):
    """Read the common temperature and voltage summary table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardRpTemperatureResult:
        """Keep sensor names including internal spaces and colons."""
        rows = report_rows(output, rf"sh(?:ow)? {_SENSORS}(?: detail)?")
        lines = Lines.from_rows([line.rstrip() for line in rows])
        lines.expect(SEPARATOR_DASH)
        feature = lines.expect(r"(\S+) SUMMARY INFORMATION")[1]
        lines.expect(SEPARATOR_DASH)
        count = lines.number(r"Number of sensors\s*:\s*(.+)")
        lines.expect(SEPARATOR_DASH)
        header = lines.expect(_COLUMNS)
        lines.expect(SEPARATOR_DASH)
        result = ShowLoggingOnboardRpTemperatureResult(
            feature=feature, sensors=_sensors(lines, header)
        )
        if count is not None:
            result["number_of_sensors"] = count
        if lines.take(SEPARATOR_DASH):
            lines.expect("Sensor Value")
            lines.expect("Total Time of each Sensor|Total sensor value duration")
            lines.expect(SEPARATOR_DASH)
            lines.expect(SEPARATOR_DASH)
            lines.expect("No historical data")
            lines.expect(SEPARATOR_DASH)
            result["historical_data"] = False
        if lines.take(SEPARATOR_DASH):
            _continuous(lines, result)
        lines.finish()
        return result
