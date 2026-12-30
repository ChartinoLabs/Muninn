"""Parser for 'show environment' command on IOS/IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_environment_alarm_contact import ContactNumber
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_environment import ShowEnvironmentResultWithNulls

SlotId = Annotated[str, SchemaDoc("Slot identifier, such as `0` or `R0`.")]


class ThresholdEntry(TypedDict):
    """Threshold values for a sensor."""

    minor: int | None
    major: int | None
    critical: int | None
    shutdown: int | None


class SensorEntry(TypedDict):
    """Schema for a single sensor reading."""

    state: NotRequired[str]
    reading: NotRequired[int]
    unit: str
    thresholds: NotRequired[ThresholdEntry]


SupplyName = Annotated[str, SchemaDoc("Power rail label, such as 12AV.")]
FanNumber = Annotated[str, SchemaDoc("Fan number.")]


class PowerSupply(TypedDict):
    """Voltage and state of one monitored rail."""

    voltage_volts: NotRequired[float]
    status: str


class Fan(TypedDict):
    """Operation and reported fan speed."""

    operation: str
    speed_percent: NotRequired[int]


class TemperatureAlert(TypedDict):
    """Warning configuration for one temperature sensor."""

    temperature_warning: str
    high_threshold_celsius: NotRequired[int]
    low_threshold_celsius: NotRequired[int]


class MonitorEvent(TypedDict):
    """An entry in the environmental monitor event log."""

    event: str
    state: str
    time: str


class ShowEnvironmentResult(TypedDict):
    """Schema for 'show environment' parsed output."""

    critical_alarms: NotRequired[int]
    major_alarms: NotRequired[int]
    minor_alarms: NotRequired[int]
    sensors: NotRequired[dict[SlotId, dict[SensorName, SensorEntry]]]
    power_supplies: NotRequired[dict[SupplyName, PowerSupply]]
    fans: NotRequired[dict[FanNumber, Fan]]
    alert_settings: NotRequired[dict[SensorName, TemperatureAlert]]
    board_temperature: NotRequired[str]
    temperatures: NotRequired[dict[SensorName, SensorEntry]]
    events: NotRequired[dict[SequenceNumber, MonitorEvent]]
    alarm_contacts: NotRequired[dict[ContactNumber, str]]


_ALARM_PATTERN = re.compile(r"Number of (\w+) alarms:\s+(\d+)", re.IGNORECASE)

_THRESHOLD_PATTERN = re.compile(r"\(([^)]+)\)\s*\(([^)]+)\)")

_READING_PATTERN = re.compile(r"(\d+)\s+(.+)")

_COLUMN_SPLIT = re.compile(r"\s{4,}")


def _parse_thresholds(text: str) -> ThresholdEntry | None:
    """Parse threshold string into structured data.

    Format: ``(minor,major,critical,shutdown)(unit)``
    Values can be integers or ``na``.  A bare ``na`` means no thresholds.
    """
    text = text.strip()
    if not text or text.lower() == "na":
        return None

    m = _THRESHOLD_PATTERN.search(text)
    if not m:
        return None

    values = [v.strip() for v in m.group(1).split(",")]
    if len(values) != 4:
        return None

    def _to_int(v: str) -> int | None:
        return None if v.lower() == "na" else int(v)

    return {
        "minor": _to_int(values[0]),
        "major": _to_int(values[1]),
        "critical": _to_int(values[2]),
        "shutdown": _to_int(values[3]),
    }


def _parse_reading(text: str) -> tuple[int, str]:
    """Parse a reading string like ``'1796 mV'`` into (value, unit)."""
    m = _READING_PATTERN.match(text.strip())
    if not m:
        msg = f"Cannot parse reading: {text!r}"
        raise ValueError(msg)
    return int(m.group(1)), m.group(2).strip()


def _alerts(lines: Lines) -> dict[str, TemperatureAlert]:
    alerts: dict[str, TemperatureAlert] = {}
    while row := lines.take(r"(.+ temperature), temperature warning: (.+)"):
        alert = TemperatureAlert(temperature_warning=row[2])
        if limit := lines.take(
            rf"Threshold: (-?\d+|{MISSING}) \(high\) (-?\d+|{MISSING}) \(low\) DegC"
        ):
            if not is_unset(limit[1]):
                alert["high_threshold_celsius"] = int(limit[1])
            if not is_unset(limit[2]):
                alert["low_threshold_celsius"] = int(limit[2])
        add(alerts, row[1], alert, row[0])
    return alerts


def _events(lines: Lines) -> dict[str, MonitorEvent]:
    events: dict[str, MonitorEvent] = {}
    lines.expect(r"SeqNum\s+Event\s+State\s+Time")
    while row := lines.take(r'(\d+)\s*:\s*(.+?)\s*:\s*"([^"]+)" at (.+)\.'):
        event = MonitorEvent(event=row[2], state=row[3].strip(), time=row[4])
        add(events, row[1], event, row[0])
    return events


def _fans(lines: Lines) -> dict[str, Fan]:
    fans: dict[str, Fan] = {}
    while row := lines.take(
        rf"Fan (\d+) Operation: ([^,]+)(?:, is running at ({NUMBER})\s+percent speed)?"
    ):
        fan = Fan(operation=row[2])
        if row[3] and not is_unset(row[3]):
            fan["speed_percent"] = int(row[3])
        add(fans, row[1], fan, row[0])
    return fans


def _temperatures(lines: Lines, result: ShowEnvironmentResult) -> None:
    while row := lines.take(
        rf"(.+ temperature),\s+temperature = (-?\d+|{MISSING}) \((C)\), (.+)"
    ):
        sensor = SensorEntry(unit=row[3], state=row[4])
        if not is_unset(row[2]):
            sensor["reading"] = int(row[2])
        add(result.setdefault("temperatures", {}), row[1], sensor, row[0])


def _monitor(output: str) -> ShowEnvironmentResult:
    """Read an ASR report without a slot or sensor table."""
    lines = Lines(output, "show environment")
    lines.expect("Power Supply Status:")
    supplies: dict[str, PowerSupply] = {}
    while row := lines.take(
        rf"(\S+)\s+Supply: (?:([+-]?\d+\.\d+) V|{MISSING}(?: V)?) (.+)"
    ):
        supply = PowerSupply(status=row[3])
        if row[2]:
            supply["voltage_volts"] = float(row[2])
        add(supplies, row[1], supply, row[0])
    if not supplies:
        raise ValueError(f"Expected power supply reading, got: {lines.next_line}")
    result = ShowEnvironmentResult(power_supplies=supplies)
    if lines.take("Fan Status:"):
        result["fans"] = _fans(lines)
    if lines.take("Alert settings:"):
        result["alert_settings"] = _alerts(lines)
    if board := lines.take(r"Board Temperature: (.+)"):
        result["board_temperature"] = board[1]
    _temperatures(lines, result)
    if lines.take("Environmental monitor experienced the following events:"):
        result["events"] = _events(lines)
    if lines.take(r"External Alarms\s*:"):
        contacts: dict[str, str] = {}
        while row := lines.take(r"ALARM CONTACT (\d+) is (.+)"):
            add(contacts, row[1], row[2], row[0])
        result["alarm_contacts"] = contacts
    lines.finish()
    return result


@register(OS.CISCO_IOS, "show environment")
@register(OS.CISCO_IOSXE, "show environment")
class ShowEnvironmentParser(
    BaseParser[ShowEnvironmentResult, "ShowEnvironmentResultWithNulls"]
):
    """Parser for 'show environment' on IOS/IOS-XE.

    Handles two table variants:

    * Without thresholds: columns separated by 4+ spaces, split by whitespace.
    * With thresholds: tab-delimited threshold column, fixed column positions
      from the header for slot/sensor/state/reading.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def _find_header(cls, lines: list[str]) -> tuple[int, bool]:
        """Find the header line index and whether thresholds are present."""
        for i, line in enumerate(lines):
            lower = line.lower()
            if "slot" in lower and "sensor" in lower and "current state" in lower:
                return i, "threshold" in lower

        msg = "No sensor table header found in output"
        raise ValueError(msg)

    @classmethod
    def _get_column_positions(cls, header: str) -> tuple[int, int, int, int]:
        """Extract column start positions from the threshold-format header."""
        lower = header.lower()
        return (
            lower.index("slot"),
            lower.index("sensor"),
            lower.index("current state"),
            lower.index("reading"),
        )

    @classmethod
    def _parse_alarms(cls, lines: list[str]) -> dict[str, int]:
        """Extract alarm counts from lines before the table."""
        alarms: dict[str, int] = {}
        for line in lines:
            m = _ALARM_PATTERN.search(line)
            if m:
                alarms[m.group(1).lower()] = int(m.group(2))
        return alarms

    @classmethod
    def _parse_line_split(cls, line: str) -> tuple[str, str, str, str] | None:
        """Parse a no-threshold data line by splitting on 4+ whitespace."""
        parts = _COLUMN_SPLIT.split(line.strip())
        if len(parts) < 4:
            return None
        return parts[0], parts[1], parts[2], parts[3]

    @classmethod
    def _parse_line_columns(
        cls, line: str, cols: tuple[int, int, int, int]
    ) -> tuple[str, str, str, str, str | None] | None:
        """Parse a threshold-format data line using column positions.

        The threshold value is separated from the reading by a tab character.
        Column positions are used for slot, sensor, state, and reading.
        """
        slot_col, sensor_col, state_col, reading_col = cols

        # Split off threshold on tab
        threshold_str: str | None = None
        main = line
        if "\t" in line:
            tab_idx = line.index("\t")
            threshold_str = line[tab_idx + 1 :].strip()
            main = line[:tab_idx]

        padded = main.ljust(reading_col + 40)
        slot = padded[slot_col:sensor_col].strip()
        sensor = padded[sensor_col:state_col].strip()
        state = padded[state_col:reading_col].strip()
        reading_str = padded[reading_col:].strip()

        if not slot or not sensor or not reading_str:
            return None
        return slot, sensor, state, reading_str, threshold_str

    @classmethod
    def _find_data_start(cls, lines: list[str], header_idx: int) -> int:
        """Find the first data line after the header, skipping separators."""
        for j in range(header_idx + 1, len(lines)):
            stripped = lines[j].strip()
            if stripped and not all(c in "-= " for c in stripped):
                return j
        return header_idx + 1

    @classmethod
    def _build_entry(
        cls, state: str, reading_str: str, threshold_str: str | None
    ) -> SensorEntry | None:
        """Build a SensorEntry from parsed field strings."""
        try:
            reading_val, unit = _parse_reading(reading_str)
        except ValueError:
            return None

        entry: SensorEntry = {
            "reading": reading_val,
            "unit": unit,
        }

        if state:
            entry["state"] = state
        if threshold_str is not None:
            threshold = _parse_thresholds(threshold_str)
            if threshold is not None:
                entry["thresholds"] = threshold

        return entry

    @classmethod
    def _parse_sensor_line(
        cls,
        line: str,
        has_thresholds: bool,
        cols: tuple[int, int, int, int] | None,
    ) -> tuple[str, str, SensorEntry] | None:
        """Parse a single sensor data line.

        Returns (slot, sensor_name, entry) or None if the line is not valid.
        """
        threshold_str: str | None = None

        if has_thresholds and cols is not None:
            parsed = cls._parse_line_columns(line, cols)
            if parsed is None:
                return None
            slot, sensor_name, state, reading_str, threshold_str = parsed
        else:
            parsed_split = cls._parse_line_split(line)
            if parsed_split is None:
                return None
            slot, sensor_name, state, reading_str = parsed_split

        entry = cls._build_entry(state, reading_str, threshold_str)
        if entry is None:
            return None

        return slot, sensor_name, entry

    @classmethod
    def _parse_sensors(
        cls,
        lines: list[str],
        has_thresholds: bool,
        cols: tuple[int, int, int, int] | None,
    ) -> dict[str, dict[str, SensorEntry]]:
        """Parse sensor data lines into structured dict."""
        sensors: dict[str, dict[str, SensorEntry]] = {}

        for line in lines:
            if not line.strip():
                continue
            if line.strip().startswith("Power") and "Supply" in line:
                break

            result = cls._parse_sensor_line(line, has_thresholds, cols)
            if result is None:
                continue

            slot, sensor_name, entry = result
            if slot not in sensors:
                sensors[slot] = {}
            sensors[slot][sensor_name] = entry

        return sensors

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentResult:
        """Parse 'show environment' output."""
        lines = output.splitlines()

        if "Power Supply Status:" in output and "current state" not in output.lower():
            return _monitor(output)
        header_idx, has_thresholds = cls._find_header(lines)
        alarms = cls._parse_alarms(lines[:header_idx])

        if "critical" not in alarms:
            msg = "No alarm counts found in output"
            raise ValueError(msg)

        data_start = cls._find_data_start(lines, header_idx)
        cols = cls._get_column_positions(lines[header_idx]) if has_thresholds else None

        sensors = cls._parse_sensors(lines[data_start:], has_thresholds, cols)

        if not sensors:
            msg = "No sensor data found in output"
            raise ValueError(msg)

        result: ShowEnvironmentResult = {
            "critical_alarms": alarms["critical"],
            "sensors": sensors,
        }
        if "major" in alarms:
            result["major_alarms"] = alarms["major"]
        if "minor" in alarms:
            result["minor_alarms"] = alarms["minor"]
        return result
