"""Parser for 'show environment temperature' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_environment_temperature import (
        ShowEnvironmentTemperatureResultWithNulls,
    )

SensorNumber = Annotated[str, SchemaDoc("External temperature sensor number.")]


class TemperatureSensorEntry(TypedDict):
    """Schema for a single temperature sensor reading."""

    temperature_value: int
    temperature_state: str
    yellow_threshold: int
    red_threshold: int


class SwitchTemperatureEntry(TypedDict):
    """Schema for a single switch temperature entry."""

    system_temperature: str
    inlet: NotRequired[TemperatureSensorEntry]
    outlet: NotRequired[TemperatureSensorEntry]
    external: NotRequired[dict[SensorNumber, TemperatureSensorEntry]]
    hotspot: NotRequired[TemperatureSensorEntry]


class SupervisorTemperatureEntry(TemperatureSensorEntry):
    """Supervisor thresholds include a critical limit."""

    critical_threshold: int


class ShowEnvironmentTemperatureResult(TypedDict):
    """Schema for 'show environment temperature' parsed output."""

    switches: NotRequired[dict[SwitchNumber, SwitchTemperatureEntry]]
    supervisor: NotRequired[SupervisorTemperatureEntry]


_SWITCH_HEADER = re.compile(r"^Switch\s+(\d+):\s+SYSTEM TEMPERATURE is\s+(\S+)")
_SENSOR_VALUE = re.compile(r"^(Inlet|Hotspot)\s+Temperature\s+Value:\s+(\d+)")
_SWITCH_SENSOR = re.compile(
    r"Switch (\d+) - (Inlet|Outlet|HotSpot|External-\d+) Temp Sensor (\d+) C"
)
_SUPERVISOR = re.compile(r"Supervisor Temperature Value: (\d+) C")
_MINOR = re.compile(r"Minor Threshold\s*:\s*(\d+) C \(Yellow\)")
_MAJOR = re.compile(r"Major Threshold\s*:\s*(\d+) C \(Red\)")
_CRITICAL = re.compile(r"Critical Threshold\s*:\s*(\d+) C")
_TEMP_STATE = re.compile(r"^Temperature\s+State:\s+(\S+)")
_YELLOW_THRESHOLD = re.compile(r"^Yellow\s+Threshold\s*:\s+(\d+)")
_RED_THRESHOLD = re.compile(r"^Red\s+Threshold\s*:\s+(\d+)")


def _parse_supervisor(lines: list[str]) -> SupervisorTemperatureEntry:
    return SupervisorTemperatureEntry(
        temperature_value=int(_extract_field(_SUPERVISOR, lines, 0, "Supervisor")),
        temperature_state=_extract_field(_TEMP_STATE, lines, 1, "Temperature State"),
        yellow_threshold=int(_extract_field(_MINOR, lines, 2, "Minor Threshold")),
        red_threshold=int(_extract_field(_MAJOR, lines, 3, "Major Threshold")),
        critical_threshold=int(
            _extract_field(_CRITICAL, lines, 4, "Critical Threshold")
        ),
    )


def _parse_sensor(
    lines: list[str], idx: int, switch_id: str, entry: SwitchTemperatureEntry
) -> int:
    if match := _SWITCH_SENSOR.fullmatch(lines[idx]):
        parent, sensor, value = match.groups()
        if parent != switch_id:
            msg = f"Sensor outside switch {parent}"
            raise ValueError(msg)
    elif match := _SENSOR_VALUE.match(lines[idx]):
        sensor, value = match.groups()
    else:
        return idx + 1

    reading = TemperatureSensorEntry(
        temperature_value=int(value),
        temperature_state=_extract_field(
            _TEMP_STATE, lines, idx + 1, "Temperature State"
        ),
        yellow_threshold=int(
            _extract_field(_YELLOW_THRESHOLD, lines, idx + 2, "Yellow Threshold")
        ),
        red_threshold=int(
            _extract_field(_RED_THRESHOLD, lines, idx + 3, "Red Threshold")
        ),
    )
    if sensor.startswith("External-"):
        sensors = entry.setdefault("external", {})
        key = sensor.removeprefix("External-")
    else:
        sensors = cast(dict[str, TemperatureSensorEntry], entry)
        key = sensor.lower()
    sensors[key] = reading
    return idx + 4


def _extract_field(
    pattern: re.Pattern[str], lines: list[str], idx: int, field_name: str
) -> str:
    """Extract a single field value from the expected line position.

    Args:
        pattern: Compiled regex with a named group to extract.
        lines: List of stripped lines.
        idx: Current line index.
        field_name: Human-readable field name for error messages.

    Returns:
        The matched group value.

    Raises:
        ValueError: If the line doesn't match the expected pattern.
    """
    if idx >= len(lines):
        msg = f"Unexpected end of output while looking for {field_name}"
        raise ValueError(msg)
    match = pattern.match(lines[idx])
    if not match:
        msg = f"Expected {field_name} at line: {lines[idx]!r}"
        raise ValueError(msg)
    return match.group(1)


@register(OS.CISCO_IOSXE, r"show environment temperature all")
@register(OS.CISCO_IOSXE, "show environment temperature")
@register(OS.CISCO_IOSXE, "show env temperature")
@register(OS.CISCO_IOS, "show environment temperature")
class ShowEnvironmentTemperatureParser(
    BaseParser[
        ShowEnvironmentTemperatureResult, "ShowEnvironmentTemperatureResultWithNulls"
    ],
):
    """Parser for 'show environment temperature' command.

    Example output:
        Switch 1: SYSTEM TEMPERATURE is OK
        Inlet Temperature Value: 29 Degree Celsius
        Temperature State: GREEN
        Yellow Threshold : 46 Degree Celsius
        Red Threshold    : 56 Degree Celsius
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentTemperatureResult:
        """Parse 'show environment temperature' output.

        Args:
            output: Raw CLI output from 'show environment temperature' command.

        Returns:
            Parsed data keyed by switch number.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        patterns = (
            _SWITCH_HEADER,
            _SENSOR_VALUE,
            _SWITCH_SENSOR,
            _SUPERVISOR,
            _TEMP_STATE,
            _YELLOW_THRESHOLD,
            _RED_THRESHOLD,
            _MINOR,
            _MAJOR,
            _CRITICAL,
        )
        lines = [
            line
            for line in map(str.strip, output.splitlines())
            if any(pattern.match(line) for pattern in patterns)
        ]
        if lines and _SUPERVISOR.fullmatch(lines[0]):
            return {"supervisor": _parse_supervisor(lines)}

        switches: dict[str, SwitchTemperatureEntry] = {}
        switch_id = ""
        idx = 0
        while idx < len(lines):
            if header := _SWITCH_HEADER.match(lines[idx]):
                switch_id, status = header.groups()
                switches[switch_id] = {"system_temperature": status}
                idx += 1
            elif switch_id:
                idx = _parse_sensor(lines, idx, switch_id, switches[switch_id])
            else:
                idx += 1

        if not switches:
            msg = "No switch temperature data found in output"
            raise ValueError(msg)

        return {"switches": switches}
