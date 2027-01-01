"""Parser for 'show environment all' command on IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_environment import ThresholdEntry, _parse_thresholds
from muninn.parsers.iosxe._cli import TimedHeader, timed_header
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset, output_lines
from muninn.parsers.iosxe._fields import add, sparse_row
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_environment_alarm_contact import (
    AlarmContact,
    ContactNumber,
    ShowEnvironmentAlarmContactParser,
)
from muninn.parsers.iosxe.show_environment_status import (
    STATUS_ROW,
    FanIndex,
    FanTrayEntry,
    PowerSupplyFanEntry,
    TrayLabel,
    read_status,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_environment_all import (
        ShowEnvironmentAllResultWithNulls,
    )

FanNumber = Annotated[str, SchemaDoc("Fan number.")]
SupplyNumber = Annotated[str, SchemaDoc("Power supply number.")]
SupplySlot = Annotated[str, SchemaDoc("Power supply slot letter or label such as PS1.")]
SwitchLocation = Annotated[
    str, SchemaDoc("Switch number or sensor location, such as `P7` or `6/4`.")
]


class FanEntry(TypedDict):
    """Schema for a single fan entry."""

    speed: NotRequired[int]
    state: NotRequired[str]
    airflow: NotRequired[str]


class FanPsEntry(TypedDict):
    """Schema for a fan power supply entry."""

    state: str
    airflow: NotRequired[str]


class TemperatureEntry(TypedDict, total=False):
    """Schema for a temperature sensor reading."""

    value: int
    state: str
    yellow_threshold: int
    red_threshold: int


class PowerSupplyEntry(TypedDict):
    """Schema for a power supply entry."""

    status: NotRequired[str]
    type: NotRequired[str]
    voltage_volts: NotRequired[int]
    model: NotRequired[str]
    capacity_watts: NotRequired[int]
    fans: NotRequired[dict[FanIndex, PowerSupplyFanEntry]]
    pid: NotRequired[str]
    serial_number: NotRequired[str]
    system_power: NotRequired[str]
    poe_power: NotRequired[str]
    watts: NotRequired[int]
    watts_pair: NotRequired[
        Annotated[list[int], SchemaDoc("Slash-separated wattages in printed order.")]
    ]


class SensorEntry(TypedDict):
    """Environmental monitor reading and optional operating range."""

    state: str
    reading: NotRequired[int]
    unit: NotRequired[str]
    minimum: NotRequired[int]
    maximum: NotRequired[int]
    thresholds: NotRequired[ThresholdEntry]


class StatusTables(TypedDict):
    """Supply and tray tables for a chassis or a numbered member."""

    power_supplies: NotRequired[dict[SupplySlot, PowerSupplyEntry]]
    absent_power_supplies: NotRequired[list[str]]
    fan_trays: NotRequired[dict[TrayLabel, FanTrayEntry]]


class SwitchEntry(StatusTables):
    """Schema for a single switch entry."""

    system_temperature_state: NotRequired[str]
    sensors: NotRequired[dict[SensorName, SensorEntry]]
    fans: NotRequired[dict[FanNumber, FanEntry]]
    fan_power_supplies: NotRequired[dict[SupplyNumber, FanPsEntry]]
    system_temperature: NotRequired[TemperatureEntry]
    power_supply_temperature: NotRequired[dict[SupplySlot, str]]
    rps_status: NotRequired[str]
    temperature: NotRequired[TemperatureEntry]
    inlet_temperature: NotRequired[TemperatureEntry]
    asic_temperature: NotRequired[TemperatureEntry]
    outlet_temperature: NotRequired[TemperatureEntry]
    hotspot_temperature: NotRequired[TemperatureEntry]


class SupervisorTemperatureEntry(TypedDict, total=False):
    """Supervisor reading and any thresholds printed on industrial switches."""

    temperature_value: int
    temperature_state: str
    yellow_threshold: int
    red_threshold: int
    critical_threshold: int


class Fantray(TypedDict, total=False):
    """Chassis fan tray readings."""

    status: str
    power_consumed_watts: int
    airflow_direction: str
    beacon_led: str
    status_led: str


class ShowEnvironmentAllResult(StatusTables, TimedHeader):
    """Schema for 'show environment all' parsed output."""

    critical_alarms: NotRequired[int]
    major_alarms: NotRequired[int]
    minor_alarms: NotRequired[int]
    configuration_mode: NotRequired[str]
    operating_state: NotRequired[str]
    active_power_supplies: NotRequired[int]
    available_power_supplies: NotRequired[int]
    fantray: NotRequired[Fantray]
    system: NotRequired[str]
    switches: NotRequired[dict[SwitchLocation, SwitchEntry]]
    contacts: NotRequired[dict[ContactNumber, AlarmContact]]
    supervisor: NotRequired[SupervisorTemperatureEntry]


# Within a field only single spaces join words. Leave column padding untouched.
_WORDS = r"\S+(?: \S+)*"

# ISR locations can be slots or subslots and have no range column.
# The sign is separated from the digits on a virtual switch ("-    999").
_SENSOR_ROW = re.compile(
    rf"^(?P<name>{_WORDS})(?:\s{{2,}}| (?=\d+\s))"
    rf"(?P<location>\S+)\s+(?P<state>{_WORDS})\s{{2,}}"
    rf"(?:(?P<sign>-) *)?(?P<reading>{NUMBER}|REDACTED)\s+(?P<unit>\S+(?: [AD]C)?)"
    r"(?:\s+(?:na|(?P<minimum>-?\d+)\s*-\s*(?P<maximum>-?\d+)))?$",
    re.IGNORECASE,
)

_STACK_SENSOR = re.compile(
    rf"^(?P<name>{_WORDS}?)(?:\s{{2,}}| (?=\d+\s))"
    rf"(?P<location>\S+)\s+(?P<state>{_WORDS})\s{{2,}}"
    rf"(?:(?P<sign>-) *)?(?P<reading>{NUMBER})(?:\s+(?P<unit>\S+))?"
    r"(?:\s+(?:na|(?P<minimum>-?\d+)\s*-\s*(?P<maximum>-?\d+)))?$",
    re.IGNORECASE,
)

# Fan table row: "  1     1 35840     OK"
_FAN_ROW = re.compile(
    r"^(?P<switch>\d+)\s+(?P<fan>\d+)\s+(?P<speed>\d+)\s+(?P<state>\S+)"
    rf"(?:\s+(?P<airflow>{_WORDS}))?$"
)

_STACK_FAN = re.compile(
    rf"(\d+)\s+(\d+)(?:\s+({NUMBER})\s+|\s{{10,}}|\s*\t\s*\t\s*)"
    rf"({_WORDS})(?:\s+(.+))?"
)
_FAN_STATUS = re.compile(r"Switch (\d+) FAN (\d+) is (.+)")
_FAN_PS = re.compile(r"FAN\s+PS-(\d+)\s+is\s+(.+?)(?:, Airflow is (.+))?", re.I)
_SYS_TEMP = re.compile(r"(?:Switch\s+(\d+):\s+)?SYSTEM\s+TEMPERATURE\s+is\s+(.+)", re.I)
_SUPPLY_TEMP = re.compile(r"POWER SUPPLY (\d+)([A-Z]) TEMPERATURE: (.+)")
_RPS_STATUS = re.compile(r"(\d+)\s+(.+?)\s+<>")

# Temperature value: "Inlet Temperature Value: 29 Degree Celsius"
_TEMP_VALUE = re.compile(
    r"^(?:(?P<sensor>Inlet|Outlet|Hotspot|System|ASIC)\s+)?Temperature\s+Value:\s+"
    rf"(?P<value>-?\d+|{MISSING})(?:\s+Degree\s+Celsius)?$",
    re.IGNORECASE,
)

# Temperature state: "Temperature State: GREEN"
_TEMP_STATE = re.compile(
    r"^(?:System )?Temperature\s+State:\s+(?P<state>.+)\s*$", re.IGNORECASE
)

# Temperature threshold: "Yellow Threshold : 46 Degree Celsius"
_TEMP_THRESHOLD = re.compile(
    r"^(?P<color>Yellow|Red)\s+Threshold\s*:\s+"
    rf"(?P<value>-?\d+|{MISSING})(?:\s+Degree\s+Celsius)?$",
    re.IGNORECASE,
)

# Power supply row: "1A  PWR-C4-950WAC-R  GEN222700VU  OK  Good  n/a  950"
_PS_COLUMNS = (
    r"^(?P<sw>\d+)(?P<slot>[A-Z])\s+"
    r"(?P<pid>\S+)\s+"
    r"(?P<serial>\S+)\s+"
    rf"(?P<status>{_WORDS})\s{{2,}}"
    r"(?P<sys_pwr>\S+)"
)
# show power detail also consumes the original table.
_PS_ROW = re.compile(
    _PS_COLUMNS + r"\s+(?P<poe_pwr>\S+)\s+(?P<watts>\d+|(?i:unknown)|--)$"
)
_ENV_PS_ROW = re.compile(
    _PS_COLUMNS + r"(?:\s{1,9}(?P<poe_pwr>\S+))?"
    rf"(?:\s+(?P<watts>\d+/\d+|{NUMBER}))?$"
)

# Power supply not present row: "3B  Not Present"
_PS_NOT_PRESENT = re.compile(
    r"^(?P<sw>\d+)(?P<slot>[A-Z])\s+Not\s+Present\s*$", re.IGNORECASE
)

_HEADERS = {
    "Sensor List: Environmental Monitoring",
    "Sensor Location State Reading Range(min-max)",
    "Sensor Location State Reading",
    "Switch FAN Speed State Airflow direction",
    "Switch FAN Speed State",
    "SW PID Serial# Status Sys Pwr PoE Pwr Watts",
    "SW Status RPS Name RPS Serial# RPS Port#",
}


def _get_or_create_switch(
    switches: dict[str, SwitchEntry], switch_id: str
) -> SwitchEntry:
    """Get or create a switch entry."""
    if switch_id not in switches:
        switches[switch_id] = SwitchEntry()
    return switches[switch_id]


def _apply_sensor(match: re.Match[str], switches: dict[str, SwitchEntry]) -> None:
    """Sensor names include the supply or probe and repeat across locations."""
    sw = _get_or_create_switch(switches, match["location"])
    sensors = sw.setdefault("sensors", {})
    name = match["name"]
    if name in sensors:
        msg = f"Repeated sensor: {match[0]}"
        raise ValueError(msg)
    entry = SensorEntry(state=match["state"].lower())
    if match["reading"].isdecimal():
        entry["reading"] = int((match["sign"] or "") + match["reading"])
    if match["unit"] and not is_unset(match["unit"]):
        entry["unit"] = match["unit"]
    if match["minimum"] is not None:
        entry["minimum"] = int(match["minimum"])
        entry["maximum"] = int(match["maximum"])
    sensors[name] = entry


def _fan_direction(line: str, switches: dict[str, SwitchEntry]) -> str | None:
    if not (row := re.fullmatch(r"Switch (\d+) FAN (\d+) direction is (.+)", line)):
        return None
    switch = switches.setdefault(row[1], SwitchEntry())
    fan = switch.setdefault("fans", {}).setdefault(row[2], FanEntry())
    if "airflow" in fan:
        raise ValueError(f"Unmatched fan direction: {line}")
    if not is_unset(row[3]):
        fan["airflow"] = row[3].lower()
    return row[1]


def _fan_row(line: str, *, strict: bool) -> re.Match[str] | None:
    if strict or "\t" in line:
        return _STACK_FAN.fullmatch(line)
    return _FAN_ROW.fullmatch(line) or _STACK_FAN.fullmatch(line)


def _add_fan(
    line: str, switches: dict[str, SwitchEntry], *, strict: bool
) -> str | None:
    if match := _FAN_STATUS.fullmatch(line):
        number, key, state = match.groups()
        entry = FanEntry()
    elif match := _fan_row(line, strict=strict):
        number, key, speed, state, airflow = match.groups()
        entry = FanEntry()
        if speed and not is_unset(speed):
            entry["speed"] = int(speed)
        if airflow and not is_unset(airflow):
            entry["airflow"] = airflow.lower()
    else:
        return _fan_direction(line, switches)
    if not strict or not is_unset(state):
        entry["state"] = state.lower()
    fans = switches.setdefault(number, SwitchEntry()).setdefault("fans", {})
    if key in fans:
        raise ValueError(f"Repeated fan: {line}")
    fans[key] = entry
    return number


def _identified(value: str, *, strict: bool) -> bool:
    return not is_unset(value) if strict else value.lower() not in {"unknown", "--"}


def _has_poe(value: str | None, *, strict: bool) -> bool:
    if value is None:
        return False
    return not is_unset(value) if strict else value.lower() not in ("n/a", "--")


def _apply_ps_row(
    match: re.Match[str], switches: dict[str, SwitchEntry], *, strict: bool = False
) -> None:
    """Apply a power supply table row match."""
    switch_id = match.group("sw")
    sw = _get_or_create_switch(switches, switch_id)
    if "power_supplies" not in sw:
        sw["power_supplies"] = {}
    slot = match.group("slot")
    if strict and slot in sw["power_supplies"]:
        raise ValueError(f"Duplicate power supply: {match[0]}")
    entry = PowerSupplyEntry()
    if "asic_temperature" not in sw or not is_unset(match["status"]):
        entry["status"] = match["status"].lower()
    if not strict or not is_unset(match["sys_pwr"]):
        entry["system_power"] = match["sys_pwr"].lower()
    # An unpowered slot can report status without any hardware identification.
    if _identified(match["pid"], strict=strict):
        entry["pid"] = match["pid"]
    if _identified(match["serial"], strict=strict):
        entry["serial_number"] = match["serial"]
    watts = match["watts"] or ""
    if re.fullmatch(r"\d+/\d+", watts):
        entry["watts_pair"] = [int(w) for w in match["watts"].split("/")]
    elif watts.isdigit():
        entry["watts"] = int(match["watts"])
    if _has_poe(match["poe_pwr"], strict=strict):
        entry["poe_power"] = match["poe_pwr"].lower()
    sw["power_supplies"][slot] = entry


def _apply_ps_not_present(
    match: re.Match[str], switches: dict[str, SwitchEntry], *, strict: bool = False
) -> None:
    """Apply a 'Not Present' power supply row match."""
    switch_id = match.group("sw")
    sw = _get_or_create_switch(switches, switch_id)
    if "power_supplies" not in sw:
        sw["power_supplies"] = {}
    slot = match.group("slot")
    if strict and slot in sw["power_supplies"]:
        raise ValueError(f"Duplicate power supply: {match[0]}")
    sw["power_supplies"][slot] = PowerSupplyEntry(status="not present")


def _supervisor(lines: Lines) -> SupervisorTemperatureEntry:
    entry = SupervisorTemperatureEntry()
    reading = rf"(?:(-?\d+) C|{MISSING}(?: C)?)"
    if value := lines.take(rf"Supervisor Temperature Value: {reading}"):
        if value[1]:
            entry["temperature_value"] = int(value[1])
    if state := lines.value(r"Temperature State: (.+)"):
        entry["temperature_state"] = state
    if lines.take("System Temperature thresholds"):
        lines.expect("-+")
        for label, color, key in (
            ("Minor", r" \(Yellow\)", "yellow_threshold"),
            ("Major", r" \(Red\)", "red_threshold"),
            ("Critical", "", "critical_threshold"),
        ):
            row = lines.take(rf"{label} Threshold\s*:\s*{reading}{color}")
            if row and row[1]:
                cast(dict, entry)[key] = int(row[1])
    return entry


def _industrial_supplies(lines: Lines) -> dict[str, PowerSupplyEntry]:
    lines.expect("-+")
    supplies: dict[str, PowerSupplyEntry] = {}
    while lines.rows:
        line = lines.rows.popleft()
        # Preserve the gaps before Type, Status, and Voltage.
        row = re.fullmatch(
            rf"POWER SUPPLY-([A-Z])\s+(\S+)\s+({_WORDS}?)"
            rf"(?:\s+(?:(\d+)V|{MISSING}V?))?",
            sparse_row(line, (18, 27, 35)),
        )
        if not row:
            raise ValueError(f"Invalid industrial supply: {line}")
        entry = PowerSupplyEntry()
        if not is_unset(row[2]):
            entry["type"] = row[2]
        if not is_unset(row[3]):
            entry["status"] = row[3].lower()
        if row[4]:
            entry["voltage_volts"] = int(row[4])
        add(supplies, row[1], entry, line)
    return supplies


def _industrial(rows: list[str]) -> ShowEnvironmentAllResult:
    """Industrial switches label supplies directly, without a switch ID."""
    lines = Lines("\n".join(rows))
    result = ShowEnvironmentAllResult()
    if lines.next_line.startswith("ALARM CONTACT "):
        contacts = []
        while lines.rows and not lines.next_line.startswith(
            (
                "Supervisor Temperature",
                "Temperature State:",
                "System Temperature",
                "Pwr Supply",
            )
        ):
            contacts.append(lines.rows.popleft())
        result["contacts"] = ShowEnvironmentAlarmContactParser.parse(
            "\n".join(contacts)
        )["contacts"]
    if supervisor := _supervisor(lines):
        result["supervisor"] = supervisor
    if lines.take(r"Pwr Supply\s+Type\s+Status\s+Voltage"):
        result["power_supplies"] = _industrial_supplies(lines)
    lines.finish()
    if not result:
        raise ValueError("Missing environment data")
    return result


_THRESHOLD_HEADING = (
    r"Sensor\s+Location\s+State\s+Reading\s+Threshold\(Minor,Major,Critical,Shutdown\)"
)
_THRESHOLD_ROW = (
    rf"((?:\S+:\s+)?{_WORDS})\s+"
    rf"(\S+)\s{{2,}}({_WORDS})\s{{2,}}"
    rf"(-?\d+|{MISSING})\s+(?P<unit>[^\s()]+(?: DC)?)"
    rf"(?:\s+({MISSING}|\([^)]+\)\s*\((?P=unit)\)))?"
)


def _threshold_sensor(row: re.Match[str], switches: dict[str, SwitchEntry]) -> None:
    line = row[0]
    name, location, state, value, unit, limits = row.groups()
    sensor = SensorEntry(state=state.lower())
    if not is_unset(value):
        sensor["reading"] = int(value)
    if not is_unset(unit):
        sensor["unit"] = unit
    if limits and not is_unset(limits):
        # The shared threshold reader uses "na" for an unavailable limit.
        limits = re.sub(rf"(?<=[(,])\s*{MISSING}\s*(?=[,)])", "na", limits)
        try:
            thresholds = _parse_thresholds(limits)
        except ValueError as error:
            raise ValueError(f"Invalid sensor thresholds: {line}") from error
        if thresholds is None:
            raise ValueError(f"Invalid sensor thresholds: {line}")
        sensor["thresholds"] = thresholds
    switch = switches.setdefault(location, SwitchEntry())
    add(switch.setdefault("sensors", {}), name, sensor, line)


def _status_tables(lines: Lines, target: StatusTables) -> None:
    status = read_status(lines)
    if "power_supplies" in status:
        target["power_supplies"] = {
            label: PowerSupplyEntry(**supply)
            for label, supply in status["power_supplies"].items()
        }
    if "absent_power_supplies" in status:
        target["absent_power_supplies"] = status["absent_power_supplies"]
    if "fan_trays" in status:
        target["fan_trays"] = status["fan_trays"]


def _chassis_details(lines: Lines, result: ShowEnvironmentAllResult) -> None:
    if mode := lines.value(r"PS Current Configuration Mode\s*:\s*(.+)"):
        result["configuration_mode"] = mode
    if state := lines.value(r"PS Current Operating State\s*:\s*(.+)"):
        result["operating_state"] = state
    if (
        active := lines.number(r"Power supplies currently active\s*:\s*(\S+)")
    ) is not None:
        result["active_power_supplies"] = active
    if (
        available := lines.number(r"Power supplies currently available\s*:\s*(\S+)")
    ) is not None:
        result["available_power_supplies"] = available
    if tray := _fantray(lines):
        result["fantray"] = tray
    if system := lines.value(r"SYSTEM\s*:\s*(.+)"):
        result["system"] = system


def _fantray(lines: Lines) -> Fantray:
    tray = Fantray()
    if status := lines.value(r"Fantray\s*:\s*(.+)"):
        tray["status"] = status
    if (
        watts := lines.number(r"Power consumed by Fantray\s*:\s*(\S+) Watts")
    ) is not None:
        tray["power_consumed_watts"] = watts
    if direction := lines.value(r"Fantray airflow direction\s*:\s*(.+)"):
        tray["airflow_direction"] = direction
    if beacon := lines.value(r"Fantray beacon LED:\s*(.+)"):
        tray["beacon_led"] = beacon
    if led := lines.value(r"Fantray status LED:\s*(.+)"):
        tray["status_led"] = led
    return tray


_CHASSIS_LINE = re.compile(
    r"Number of (?:Critical|Major|Minor) alarms:"
    r"|PS Current (?:Configuration Mode|Operating State)\s*:"
    r"|Power supplies currently (?:active|available)\s*:|Power consumed by Fantray\s*:"
    r"|Fantray(?: airflow direction| beacon LED| status LED)?\s*:|SYSTEM\s*:"
)


def _threshold_report(rows: list[str]) -> ShowEnvironmentAllResult:
    sensor = re.compile(_THRESHOLD_ROW)
    lines = Lines.from_rows(
        [
            line
            for line in _sensor_rows(rows, sensor)
            if re.fullmatch(_THRESHOLD_HEADING, line)
            or sensor.fullmatch(line)
            or _CHASSIS_LINE.match(line)
            or STATUS_ROW.match(line)
        ]
    )
    result = ShowEnvironmentAllResult()
    for severity in ("Critical", "Major", "Minor"):
        count = lines.number(rf"Number of {severity} alarms:\s+(\S+)")
        if count is not None:
            cast(dict, result)[severity.lower() + "_alarms"] = count
    location = lines.expect(_THRESHOLD_HEADING)[0].index("Location")
    switches: dict[str, SwitchEntry] = {}
    while row := lines.take(_THRESHOLD_ROW):
        # A final word inside the sensor column cannot identify its location.
        if row.end(2) <= location or is_unset(row[2]):
            raise ValueError(f"Missing sensor location: {row[0]}")
        _threshold_sensor(row, switches)
    if not switches:
        raise ValueError(f"Expected sensor reading: {lines.next_line}")
    result["switches"] = switches
    if lines.next_line.startswith(("Power ", "Fan ")):
        _status_tables(lines, result)
    _chassis_details(lines, result)
    while header := lines.take(r"Switch:(\d+)"):
        member = SwitchEntry()
        add(switches, header[1], member, header[0])
        _status_tables(lines, member)
    lines.finish()
    return result


@register(OS.CISCO_IOSXE, "show env stack")
@register(OS.CISCO_IOSXE, "show environment stack")
@register(OS.CISCO_IOSXE, "show env all")
@register(OS.CISCO_IOSXE, "show environment all")
class ShowEnvironmentAllParser(
    BaseParser[ShowEnvironmentAllResult, "ShowEnvironmentAllResultWithNulls"]
):
    """Parser for 'show environment all' command.

    Example output::

        Switch   FAN   Speed   State
        ---------------------------------------------------
          1     1 35840     OK
        FAN PS-1 is OK
        Switch 1: SYSTEM TEMPERATURE is OK
        Inlet Temperature Value: 29 Degree Celsius
        Temperature State: GREEN
        Yellow Threshold : 46 Degree Celsius
        Red Threshold    : 56 Degree Celsius
        SW  PID                 Serial#     Status           Sys Pwr  PoE Pwr  Watts
        1A  PWR-C4-950WAC-R     GEN222700VU  OK              Good     n/a      950
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentAllResult:
        """Parse 'show environment all' output.

        Args:
            output: Raw CLI output from 'show environment all' command.

        Returns:
            Parsed environment data keyed by switch number or sensor location.

        Raises:
            ValueError: If no environment data is found.
        """
        lines = output_lines(output, r"env(?:ironment)? (?:all|stack)")
        if any(re.fullmatch(_THRESHOLD_HEADING, line.strip()) for line in lines):
            return _threshold_report(lines)
        switches: dict[str, SwitchEntry] = {}
        # The released layouts ignore unrecognized lines and allow headerless
        # supply fan and temperature fragments for switch 1.
        strict = any(_NEW_LAYOUT.match(line.strip()) for line in lines)
        number = "1"
        temperature = None
        sensor = _STACK_SENSOR if strict else _SENSOR_ROW
        for line in _rows(lines, strict=strict):
            if (
                SEPARATOR_DASH_SPACE_RE.fullmatch(line)
                or " ".join(line.split()) in _HEADERS
            ):
                continue
            if match := sensor.fullmatch(line):
                _apply_sensor(match, switches)
            elif fan := _add_fan(line, switches, strict=strict):
                number = fan
                temperature = None
            elif _supply_line(line, switches, strict=strict):
                continue
            elif temperature and _temperature_line(line, temperature[1], strict=strict):
                if _finish_temperature(temperature, switches, number, strict=strict):
                    temperature = None
            else:
                number, temperature = _member_line(
                    line, switches, number, temperature, strict=strict
                )
        return _switch_result(lines, switches)


def _timing(lines: list[str]) -> TimedHeader:
    labels = ("Load for five secs:", "for five secs:", "Time source is ")
    header = Lines.from_rows(
        [line.strip() for line in lines if line.strip().startswith(labels)]
    )
    if header.next_line.startswith("for five secs:"):
        header.rows[0] = "Load " + header.next_line
    return timed_header(header)


def _switch_result(
    lines: list[str], switches: dict[str, SwitchEntry]
) -> ShowEnvironmentAllResult:
    if not switches:
        if lines and lines[0].strip().startswith(
            ("ALARM CONTACT ", "Supervisor Temperature Value:", "Pwr Supply ")
        ):
            return _industrial(lines)
        raise ValueError("Missing environment data")
    return ShowEnvironmentAllResult(switches=switches, **_timing(lines))


def _finish_temperature(
    temperature: tuple[str, TemperatureEntry],
    switches: dict[str, SwitchEntry],
    number: str,
    *,
    strict: bool,
) -> bool:
    """The original layouts only publish complete temperature blocks."""
    key, entry = temperature
    if (strict and entry) or len(entry) == 4:
        switch = switches.setdefault(number, SwitchEntry())
        cast(dict[str, TemperatureEntry], switch)[key] = entry
    return not strict and "red_threshold" in entry


def _supply_columns(line: str, starts: list[int], *, asic: bool) -> str:
    """Keep empty PID, serial, or power columns from shifting later fields."""
    if any(line[i - 1 : i].strip() for i in starts[1:]):
        return line
    cells = [
        line[i:j].strip() for i, j in zip(starts, [*starts[1:], len(line)], strict=True)
    ]
    if all(cells) or (not cells[3] and (not asic or not any(cells[4:]))):
        return line
    padded = "  ".join(cell or "--" for cell in cells)
    return padded if _ENV_PS_ROW.fullmatch(padded) else line


def _rows(lines: list[str], *, strict: bool) -> Iterator[str]:
    if not strict:
        in_fans = False
        for line in _sensor_rows(lines, _SENSOR_ROW):
            if " ".join(line.split()) in _HEADERS:
                in_fans = line.startswith("Switch")
            elif (
                in_fans
                and re.match(r"\d+\s+\d+\s", line)
                and not _fan_row(line, strict=False)
            ):
                raise ValueError(f"Invalid fan row: {line}")
            yield line
        return
    columns = []
    asic = any(line.strip().startswith("ASIC Temperature Value:") for line in lines)
    for line in _sensor_rows(lines):
        if " ".join(line.split()) == "SW PID Serial# Status Sys Pwr PoE Pwr Watts":
            columns = [
                line.index(label)
                for label in ("SW", "PID", "Serial#", "Status", "Sys", "PoE", "Watts")
            ]
        elif columns and re.match(r"\d+[A-Z]\s", line):
            line = _supply_columns(line, columns, asic=asic)
        yield line


def _sensor_rows(
    lines: list[str], pattern: re.Pattern[str] = _STACK_SENSOR
) -> Iterator[str]:
    """Join a sensor name that wraps before the location column."""
    location = None
    name = None
    for raw in lines:
        line = raw.strip()
        if re.match(r"Sensor\s+Location\s+State\s+Reading", line):
            location = raw.index("Location")
            name = None
        elif (
            line.startswith(("Switch ", "Switch\t", "SW ", "Switch:"))
            or re.fullmatch(r"(?:Power|Fan)\s+Fan States", line)
            or _CHASSIS_LINE.match(line)
        ):
            location = None
        elif location and not SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            if (
                name
                and raw.startswith(" " * location)
                and pattern.fullmatch(name + raw)
            ):
                line = name + raw
            elif not pattern.fullmatch(line):
                if len(re.split(r"\s{2,}", line)) >= 4:
                    raise ValueError(f"Invalid sensor row: {line}")
                if len(line) >= location - 1 and re.fullmatch(_WORDS, line):
                    name = name or line
                if name:
                    continue
            name = None
        yield line


_NEW_LAYOUT = re.compile(
    r"SWITCH: \d+$|Switch \d+ FAN |PS\d+ Status word\s|"
    r"SYSTEM TEMPERATURE is |POWER SUPPLY \d+[A-Z] TEMPERATURE:"
)


def _supply_line(line: str, switches: dict[str, SwitchEntry], *, strict: bool) -> bool:
    if match := (_ENV_PS_ROW if strict else _PS_ROW).fullmatch(line):
        _apply_ps_row(match, switches, strict=strict)
    elif match := _PS_NOT_PRESENT.fullmatch(line):
        _apply_ps_not_present(match, switches, strict=strict)
    elif match := _SUPPLY_TEMP.fullmatch(line):
        supply = switches.setdefault(match[1], SwitchEntry())
        temperatures = supply.setdefault("power_supply_temperature", {})
        if match[2] in temperatures:
            raise ValueError(f"Repeated power supply temperature: {line}")
        temperatures[match[2]] = match[3].lower()
    elif match := _RPS_STATUS.fullmatch(line):
        switch = switches.setdefault(match[1], SwitchEntry())
        if "rps_status" in switch:
            raise ValueError(f"Repeated RPS status: {line}")
        switch["rps_status"] = match[2].lower()
    else:
        return False
    return True


def _member_line(
    line: str,
    switches: dict[str, SwitchEntry],
    number: str,
    temperature: tuple[str, TemperatureEntry] | None,
    *,
    strict: bool,
) -> tuple[str, tuple[str, TemperatureEntry] | None]:
    if match := re.fullmatch(r"SWITCH: (\d+)", line):
        if match[1] in switches:
            raise ValueError(f"Repeated switch: {line}")
        return match[1], None
    if match := _SYS_TEMP.fullmatch(line):
        number = match[1] or number
        switch = switches.setdefault(number, SwitchEntry())
        if strict and "system_temperature_state" in switch:
            raise ValueError(f"Repeated temperature: {line}")
        switch["system_temperature_state"] = match[2].lower()
        return number, None
    if match := _FAN_PS.fullmatch(line):
        switch = switches.setdefault(number, SwitchEntry())
        _supply_fan(match, switch, strict=strict)
    elif (match := _TEMP_VALUE.fullmatch(line)) and (
        strict or (match["sensor"] or "").lower() != "asic"
    ):
        temperature = _start_temperature(
            match, switches.get(number, SwitchEntry()), strict=strict
        )
        _finish_temperature(temperature, switches, number, strict=strict)
    elif strict:
        raise ValueError(f"Invalid environment row: {line}")
    return number, temperature


def _supply_fan(match: re.Match[str], switch: SwitchEntry, *, strict: bool) -> None:
    fans = switch.setdefault("fan_power_supplies", {})
    if strict and match[1] in fans:
        raise ValueError(f"Duplicate supply fan: {match[0]}")
    entry = FanPsEntry(state=match[2].lower())
    if match[3] and not is_unset(match[3]):
        entry["airflow"] = match[3].lower()
    fans[match[1]] = entry


def _start_temperature(
    match: re.Match[str], switch: SwitchEntry, *, strict: bool
) -> tuple[str, TemperatureEntry]:
    sensor = match["sensor"]
    key = sensor.lower() + "_temperature" if sensor else "temperature"
    if strict and key in switch:
        raise ValueError(f"Repeated temperature: {match[0]}")
    entry = TemperatureEntry()
    if not is_unset(match["value"]):
        entry["value"] = int(match["value"])
    return key, entry


def _temperature_line(line: str, entry: TemperatureEntry, *, strict: bool) -> bool:
    if match := _TEMP_STATE.fullmatch(line):
        key = "state"
        value = match["state"].lower()
    elif match := _TEMP_THRESHOLD.fullmatch(line):
        key = match["color"].lower() + "_threshold"
        value = match["value"]
    else:
        return False
    if strict and key in entry:
        raise ValueError(f"Repeated temperature property: {line}")
    if not is_unset(value):
        cast(dict[str, object], entry)[key] = value if key == "state" else int(value)
    return True
