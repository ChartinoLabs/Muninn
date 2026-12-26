"""Parse IOS-XE onboard temperature, voltage, and PoE sensor logs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add, blocks
from muninn.parsers.iosxe._logging_onboard import Timestamp, report_lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_sensors import (
        ShowLoggingOnboardSensorsResultWithNulls,
    )

SensorId = Annotated[str, SchemaDoc("Sensor ID, or sensor name if the ID is absent.")]
SensorValue = Annotated[str, SchemaDoc("Sensor value in the duration table.")]


class Sensor(TypedDict):
    """Sensor name, normal range, and maximum reading."""

    name: str
    normal_range_min: NotRequired[int]
    normal_range_max: NotRequired[int]
    maximum_sensor_value: NotRequired[int]
    maximum_sensor_value_volts: NotRequired[int]


class SensorSummary(TypedDict):
    """Sensor summary and optional duration histogram."""

    number_of_sensors: NotRequired[int]
    sensors: dict[SensorId, Sensor]
    total_duration: NotRequired[dict[SensorValue, dict[SensorId, str]]]


class ContinuousSensors(TypedDict):
    """Sensor names and time series indexed by the printed IDs."""

    sensors: dict[SensorId, str]
    sensor_voltage_volts: NotRequired[
        Annotated[int, SchemaDoc("Voltage printed in the time series heading.")]
    ]
    temperature_celsius: NotRequired[dict[Timestamp, dict[SensorId, int]]]
    voltage_volts: NotRequired[dict[Timestamp, dict[SensorId, int]]]


class ShowLoggingOnboardSensorsResult(TypedDict):
    """Summary and continuous information for one sensor feature."""

    feature: str
    summary: NotRequired[SensorSummary]
    continuous: NotRequired[ContinuousSensors]


_NUMBER = rf"(?:-?\d+|{MISSING})"
_SENSOR_ID = re.compile(r"(.+?)\s+(\d+)")
_SENSOR = re.compile(
    rf"(.+?)\s+({NUMBER})\s+(?:({_NUMBER})\s+-\s+({_NUMBER})|{MISSING})"
    rf"(?:\s+({_NUMBER}))?"
)
_COUNT = re.compile(rf"Number of sensors\s*:\s*({NUMBER})")
_HISTOGRAM = "Sensor Value Total duration at sensor value by each sensor"
_SAMPLE = re.compile(r"(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})\s+(.+)")


def _split_name(line: str) -> str:
    # The ID starts in column 27, even if the name fills its column.
    if len(line) > 26 and not line[25].isspace() and line[26].isdigit():
        return line[:26] + " " + line[26:]
    return line


def _sensor_row(line: str, header: str) -> re.Match[str] | None:
    """Keep blank IDs and range limits from shifting later columns."""
    row = _SENSOR.fullmatch(line)
    start, low, high = (header.index(label) for label in ("ID", "Normal", "Maximum"))
    # Compact rows and overflowing names move the range out of its column.
    if len(line) <= start or (row and row[3] and row.start(3) != low):
        return row
    name = line[:start].strip()
    sensor_id = line[start:low].strip() or "-"
    if not re.fullmatch(NUMBER, sensor_id):
        return None
    limits = line[low:high].strip()
    if re.fullmatch(rf"-\s+{_NUMBER}", limits):
        limits = "- " + limits
    elif re.fullmatch(rf"{_NUMBER}\s+-", limits):
        limits += " -"
    return _SENSOR.fullmatch(
        f"{name} {sensor_id} {limits or '-'} {line[high:]}".strip()
    )


def _sensor(line: str, feature: str, header: str) -> tuple[str, Sensor]:
    match = _sensor_row(line, header)
    if not match:
        raise ValueError(f"Invalid sensor summary: {line}")
    name, sensor_id, low, high, maximum = match.groups("")
    if feature == "POE":
        name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    entry = Sensor(name=name)
    if not is_unset(low):
        entry["normal_range_min"] = int(low)
    if not is_unset(high):
        entry["normal_range_max"] = int(high)
    if not is_unset(maximum):
        if header.endswith("(Volts)"):
            entry["maximum_sensor_value_volts"] = int(maximum)
        else:
            entry["maximum_sensor_value"] = int(maximum)
    return name if is_unset(sensor_id) else sensor_id, entry


def _values(
    ids: list[str], row: re.Match[str], pattern: str, *, width: int
) -> dict[str, str]:
    """Match each column to its sensor before removing missing readings."""
    line = row[0]
    cells = re.findall(CELL, row[2])
    if len(cells) != len(ids):
        # Samples are right-aligned after the timestamp. Histogram durations
        # are left-aligned starting in column 25.
        start = 24 if width == 8 else row.end(1)
        end = start + len(ids) * width
        if line[row.end(1) : start].strip() or len(line) > end:
            raise ValueError(f"Wrong number of sensor values: {line}")
        cells = [line[i : i + width] for i in range(start, end, width)]
        for cell in cells:
            if cell.strip() and cell[-1 if width == 4 else 0].isspace():
                raise ValueError(f"Misaligned sensor values: {line}")
    values = {}
    for sensor_id, value in zip(ids, cells, strict=True):
        value = value.strip()
        if is_unset(value):
            continue
        if not re.fullmatch(pattern, value):
            raise ValueError(f"Invalid sensor value: {line}")
        values[sensor_id] = value
    return values


def _durations(lines: list[str], ids: list[str]) -> dict[str, dict[str, str]]:
    if len(lines) < 2 or lines[1] not in {
        "Total sensor value duration",
        "Total Time of each Sensor",
    }:
        raise ValueError(f"Invalid sensor duration heading: {lines[:2]}")
    if lines[2:] == ["No historical data"]:
        return {}
    if len(lines) < 4 or " ".join(lines[2].split()) != _HISTOGRAM:
        raise ValueError(f"Invalid sensor duration table: {lines[2:4]}")
    durations: dict[str, dict[str, str]] = {}
    for line in lines[3:]:
        row = re.fullmatch(r"(-?\d+)\s+(.+)", line)
        if not row:
            raise ValueError(f"Invalid sensor duration: {line}")
        values = _values(ids, row, r"\d+[a-zA-Z]+", width=8)
        add(durations, row[1], values, line)
    return durations


def _summary_rows(lines: list[str], feature: str) -> dict[str, Sensor]:
    header = lines[0]
    start = header.index("ID")
    sensors: dict[str, Sensor] = {}
    index = 1
    while index < len(lines):
        line = lines[index]
        index += 1
        if index < len(lines) and lines[index].startswith(" " * start):
            name = line.ljust(start) if len(line) <= start else line + " "
            line = name + lines[index][start:]
            index += 1
        sensor_id, entry = _sensor(line, feature, header)
        add(sensors, sensor_id, entry, line)
    if not sensors:
        raise ValueError("Missing sensor summary rows")
    return sensors


def _summary(lines: list[str], feature: str) -> SensorSummary:
    count = _COUNT.fullmatch(lines[0]) if lines else None
    if count:
        lines = lines[1:]
    header = " ".join(lines[0].split()) if lines else ""
    columns = "Sensor ID Normal Range Maximum Sensor Value"
    if header not in {columns, columns + " (Volts)"}:
        raise ValueError(f"Invalid sensor summary headings: {lines[:2]}")
    end = lines.index("Sensor Value") if "Sensor Value" in lines else len(lines)
    sensors = _summary_rows(lines[:end], feature)
    summary = SensorSummary(sensors=sensors)
    if count and not is_unset(count[1]):
        summary["number_of_sensors"] = int(count[1])
    if end < len(lines):
        summary["total_duration"] = _durations(lines[end:], list(sensors))
    return summary


def _samples(lines: list[str], ids: list[str]) -> dict[str, dict[str, int]]:
    if not lines or " ".join(lines[0].split()) != "MM/DD/YYYY HH:MM:SS | Sensor Value":
        raise ValueError(f"Invalid sensor sample heading: {lines[:1]}")
    samples: dict[str, dict[str, int]] = {}
    for line in lines[1:]:
        row = _SAMPLE.fullmatch(line)
        if not row:
            raise ValueError(f"Invalid sensor sample: {line}")
        values = _values(ids, row, r"-?\d+", width=4)
        add(samples, row[1], {key: int(v) for key, v in values.items()}, line)
    if not samples:
        raise ValueError("Missing sensor samples")
    return samples


def _continuous(
    lines: list[str], feature: str, summary: SensorSummary | None
) -> ContinuousSensors:
    if not lines or " ".join(lines[0].split()) != "Sensor ID":
        raise ValueError(f"Invalid continuous sensor heading: {lines[:1]}")
    sensors: dict[str, str] = {}
    rows = iter(lines[1:])
    for line in rows:
        if line.lstrip().startswith("Time Stamp") and "|" in line:
            break
        row = _SENSOR_ID.fullmatch(line) or _SENSOR_ID.fullmatch(_split_name(line))
        if not row:
            raise ValueError(f"Invalid sensor ID row: {line}")
        if summary and summary["sensors"].get(row[2], {}).get("name") != row[1]:
            raise ValueError(f"Inconsistent sensor ID: {line}")
        add(sensors, row[2], row[1], line)
    else:
        raise ValueError("Missing sensor timestamp heading")
    header = " ".join(line.split())
    samples = _samples(list(rows), list(sensors))
    if feature == "TEMPERATURE" and header == "Time Stamp | Sensor Temperature 0C":
        return {"sensors": sensors, "temperature_celsius": samples}
    voltage = re.fullmatch(r"Time Stamp \| Sensor Voltage (\d+)V", header)
    if feature == "VOLTAGE" and voltage:
        return {
            "sensors": sensors,
            "sensor_voltage_volts": int(voltage[1]),
            "voltage_volts": samples,
        }
    raise ValueError(f"Invalid sensor units: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) "
    r"(?P<feature>poe|temperature|voltage) detail",
    doc_template="show logging onboard switch <switch> <feature> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard(?: switch (?P<switch>\S+))? slot (?P<slot>\S+) "
    r"(?P<feature>temperature|voltage)",
    doc_template="show logging onboard [switch <switch>] slot <slot> <feature>",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) rp (?P<mode>\S+) voltage detail",
    doc_template="show logging onboard switch <switch> rp <mode> voltage detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard rp (?P<rp>[^\s|]+) "
    r"(?P<feature>temperature|voltage)(?: detail)?",
    doc_template="show logging onboard rp <rp> <feature> [detail]",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) rp active "
    r"(?P<feature>temperature|voltage) continuous",
    doc_template="show logging onboard switch <switch> rp active <feature> continuous",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard rp (?P<mode>\S+) "
    r"(?P<feature>temperature|voltage) continuous",
    doc_template="show logging onboard rp <mode> <feature> continuous",
)
class ShowLoggingOnboardSensorsParser(
    BaseParser[
        ShowLoggingOnboardSensorsResult, "ShowLoggingOnboardSensorsResultWithNulls"
    ]
):
    """Read sensor summaries, duration histograms, and continuous logs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardSensorsResult:
        """Parse the sections in the order printed."""
        result: ShowLoggingOnboardSensorsResult | None = None
        pattern = r"(TEMPERATURE|VOLTAGE|POE) (SUMMARY|CONTINUOUS) INFORMATION"
        for heading, lines in blocks(report_lines(output, aligned=True), pattern):
            feature, section = heading.groups()
            if result is None:
                result = ShowLoggingOnboardSensorsResult(feature=feature)
            if result["feature"] != feature or section.lower() in result:
                raise ValueError(f"Unexpected sensor section: {heading[0]}")
            if section == "SUMMARY":
                result["summary"] = _summary(lines, feature)
            else:
                result["continuous"] = _continuous(
                    lines, feature, result.get("summary")
                )
        if result is None:
            raise ValueError("Missing onboard sensor information")
        return result
