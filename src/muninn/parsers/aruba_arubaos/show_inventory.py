"""Parse ArubaOS 'show inventory' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import (
    insert,
    lines,
    measurement,
    yes_no,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_inventory import ShowInventoryResultWithNulls


Slot = Annotated[str, SchemaDoc("Supervisor card slot.")]
SupplyId = Annotated[str, SchemaDoc("Power supply number.")]
FanId = Annotated[str, SchemaDoc("Fan number.")]
Board = Annotated[str, SchemaDoc("Board name.")]
Monitor = Annotated[str, SchemaDoc("Voltage monitor identifier.")]


class SupervisorCard(TypedDict, total=False):
    """System and card identifiers from the supervisor section."""

    system_serial_number: str
    system_date: str
    cpu_card_serial_number: str
    cpu_card_date: str
    cpu_card_assembly_number: str
    cpu_card_revision: str
    interface_card_serial_number: str
    interface_card_date: str
    interface_card_assembly_number: str
    interface_card_revision: str
    sc_model: str
    hw_mac_start: str
    hw_mac_end: str
    cpld_version: str


class PowerSupply(TypedDict, total=False):
    """Power supply status, identifiers, and ratings."""

    present: bool
    output_12v_ok: bool
    fan_ok: bool
    aruba_model_number: str
    vendor_and_model_number: str
    serial_number: str
    mfg_date: str
    output_1_config: str
    input_min: str
    input_max: str


class Temperature(TypedDict, total=False):
    """Sensor reading and location."""

    temperature_c: int
    description: str


class Fan(TypedDict, total=False):
    """Fan speed, voltage, and speed setting."""

    speed_rpm: int
    voltage_v: float
    speed: str


class Voltage(TypedDict, total=False):
    """Nominal and sensed voltages of a rail."""

    nominal_v: float
    sense_v: float


class ShowInventoryResult(TypedDict):
    """Controller hardware and environmental readings."""

    supervisor_cards: dict[Slot, SupervisorCard]
    power_supplies: NotRequired[dict[SupplyId, PowerSupply]]
    temperatures: NotRequired[dict[Board, dict[SensorName, Temperature]]]
    fans: NotRequired[dict[FanId, Fan]]
    voltages: NotRequired[dict[Board, dict[Monitor, dict[SensorName, Voltage]]]]


_SERIAL = re.compile(r"(\S+)(?:\s+\(Date:\s*(.+)\))?")
_REVISION = re.compile(r"\(Rev:\s*(.+)\)")
_MAC_RANGE = re.compile(rf"({MAC_ADDRESS_COLON}) to ({MAC_ADDRESS_COLON})")
_TEXT = re.compile(r"(.+)")
_CARD_FIELDS = {
    "System Serial#": (_SERIAL, ("system_serial_number", "system_date")),
    "CPU Card Serial#": (_SERIAL, ("cpu_card_serial_number", "cpu_card_date")),
    "CPU Card Assembly#": (_TEXT, ("cpu_card_assembly_number",)),
    "CPU Card Revision": (_REVISION, ("cpu_card_revision",)),
    "Interface Card Serial#": (
        _SERIAL,
        ("interface_card_serial_number", "interface_card_date"),
    ),
    "Interface Card Assembly#": (_TEXT, ("interface_card_assembly_number",)),
    "Interface Card Revision": (_REVISION, ("interface_card_revision",)),
    "SC Model#": (_TEXT, ("sc_model",)),
    "HW MAC Addr": (_MAC_RANGE, ("hw_mac_start", "hw_mac_end")),
    "CPLD Version": (_REVISION, ("cpld_version",)),
}
_SUPPLY_FIELDS = {
    "Present": "present",
    "12V OK": "output_12v_ok",
    "Fan OK": "fan_ok",
    "Aruba Model No": "aruba_model_number",
    "Vendor & Model No": "vendor_and_model_number",
    "Serial No": "serial_number",
    "MFG Date": "mfg_date",
    "Output 1 Config": "output_1_config",
    "Input Min": "input_min",
    "Input Max": "input_max",
}
_VALUE = r"(not set|\S+)"
_TEMP = re.compile(rf":\s+(.+? Temp)\s+{_VALUE} C(?: \((.+)\))?")
_FAN = re.compile(rf"{_VALUE} rpm \({_VALUE} V\)(?:,\s*Speed (.+))?")
_VOLT = re.compile(rf":\s+(.+?)\s+{_VALUE}V sense {_VALUE} V")


def _integer(value: str, row: str) -> int:
    if not re.fullmatch(r"-?\d+", value):
        raise ValueError(f"Invalid inventory measurement: {row}")
    return int(value)


def _label(row: str, *, nested: bool = False) -> tuple[str, str]:
    text = row.partition(":")[2] if nested else row
    label, sep, value = text.partition(":")
    if not sep or not label.strip():
        raise ValueError(f"Invalid inventory label: {row}")
    return " ".join(label.split()), value.strip()


def _supervisor(rows: list[str], header: str) -> SupervisorCard:
    fields: dict[str, str] = {}
    seen = set()
    while rows:
        label, value = _label(rows[0])
        if label not in _CARD_FIELDS:
            break
        row = rows.pop(0)
        if label in seen:
            raise ValueError(f"Duplicate card field: {row}")
        seen.add(label)
        if not populated(value):
            continue
        pattern, keys = _CARD_FIELDS[label]
        if not (match := pattern.fullmatch(value)):
            raise ValueError(f"Invalid card field: {row}")
        for key, part in zip(keys, match.groups(), strict=True):
            if populated(part):
                fields[key] = part
    if not fields:
        raise ValueError(f"Missing supervisor card details: {header} {rows[:1]}")
    return cast(SupervisorCard, fields)


def _power(rows: list[str]) -> PowerSupply:
    fields: dict[str, str | bool] = {}
    seen = set()
    for row in rows:
        label, value = _label(row, nested=True)
        if not seen and label != "Present":
            raise ValueError(f"Missing power supply status: {row}")
        key = _SUPPLY_FIELDS.get(label)
        if not key or key in seen:
            raise ValueError(f"Unexpected power supply field: {row}")
        seen.add(key)
        if not populated(value):
            continue
        if key in {"present", "output_12v_ok", "fan_ok"}:
            fields[key] = yes_no(value, row)
        else:
            fields[key] = value
    return cast(PowerSupply, fields)


def _temperatures(rows: list[str]) -> dict[str, Temperature]:
    readings: dict[str, Temperature] = {}
    for row in rows:
        match = _TEMP.fullmatch(row.strip())
        if not match:
            raise ValueError(f"Invalid temperature: {row}")
        sensor = " ".join(match[1].split())
        reading = Temperature()
        if populated(match[2]):
            reading["temperature_c"] = _integer(match[2], row)
        if populated(match[3]):
            reading["description"] = match[3]
        insert(readings, sensor, reading, row)
    return readings


def _voltages(rows: list[str]) -> dict[str, Voltage]:
    readings: dict[str, Voltage] = {}
    for row in rows:
        match = _VOLT.fullmatch(row.strip())
        if not match:
            raise ValueError(f"Invalid voltage: {row}")
        reading = Voltage()
        if populated(match[2]):
            reading["nominal_v"] = measurement(match[2], "", row)
        if populated(match[3]):
            reading["sense_v"] = measurement(match[3], "", row)
        insert(readings, match[1], reading, row)
    return readings


def _fan(value: str, row: str) -> Fan:
    match = _FAN.fullmatch(value)
    if not match:
        raise ValueError(f"Invalid fan: {row}")
    fan = Fan()
    if populated(match[1]):
        fan["speed_rpm"] = _integer(match[1], row)
    if populated(match[2]):
        fan["voltage_v"] = measurement(match[2], "", row)
    if populated(match[3]):
        fan["speed"] = match[3]
    return fan


def _details(rows: list[str], row: str) -> list[str]:
    details = []
    while rows and rows[0].lstrip().startswith(":"):
        details.append(rows.pop(0))
    if not details:
        raise ValueError(f"Missing inventory readings: {row}")
    return details


def _monitors(rows: list[str], row: str) -> dict[str, dict[str, Voltage]]:
    monitors: dict[str, dict[str, Voltage]] = {}
    while rows:
        label, value = _label(rows[0])
        if value or not re.fullmatch(r"\S+", label):
            break
        header = rows.pop(0)
        insert(monitors, label, _voltages(_details(rows, header)), header)
    if not monitors:
        raise ValueError(f"Missing voltage monitors: {row}")
    return monitors


def _section(result: ShowInventoryResult, rows: list[str]) -> None:
    row = rows.pop(0)
    label, value = _label(row)
    if label == "Supervisor Card slot":
        insert(result["supervisor_cards"], value, _supervisor(rows, row), row)
    elif match := re.fullmatch(r"Power Supply (\d+)", label):
        details = [row]
        while rows and rows[0].lstrip().startswith(":"):
            details.append(rows.pop(0))
        insert(result.setdefault("power_supplies", {}), match[1], _power(details), row)
    elif match := re.fullmatch(r"Fan (\d+)", label):
        insert(result.setdefault("fans", {}), match[1], _fan(value, row), row)
    elif not value and label.endswith(" Board Temperatures"):
        board = label.removesuffix(" Temperatures")
        readings = _temperatures(_details(rows, row))
        insert(result.setdefault("temperatures", {}), board, readings, row)
    elif not value and label.endswith(" Board Voltages"):
        board = label.removesuffix(" Voltages")
        insert(result.setdefault("voltages", {}), board, _monitors(rows, row), row)
    else:
        raise ValueError(f"Unexpected inventory line: {row}")


@register(OS.ARUBA_ARUBAOS, "show inventory")
class ShowInventoryParser(
    BaseParser[ShowInventoryResult, "ShowInventoryResultWithNulls"]
):
    """Parse 'show inventory'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInventoryResult:
        """Read hardware sections and group sensor values by board and monitor."""
        rows = lines(output, cls.command)
        result = ShowInventoryResult(supervisor_cards={})
        while rows:
            _section(result, rows)
        if not result["supervisor_cards"]:
            raise ValueError("Missing supervisor card")
        return result
