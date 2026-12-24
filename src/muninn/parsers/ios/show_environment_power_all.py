"""Parser for 'show environment power all' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_environment_power_all import (
        ShowEnvironmentPowerAllResultWithNulls,
    )

SupplyId = Annotated[
    str,
    SchemaDoc("Supply number, slot letter, switch number, or SW label, such as `1A`."),
]
SourceName = Annotated[str, SchemaDoc("Power source label or interface name.")]


class SensorReading(TypedDict):
    """Power sensor status and reading with units."""

    status: str
    reading: str


class PowerSupplyEntry(TypedDict):
    """Schema for a single power supply entry."""

    pid: NotRequired[str]
    serial: NotRequired[str]
    status: NotRequired[str]
    type: NotRequired[str]
    voltage_volts: NotRequired[int]
    watts_pair: NotRequired[
        Annotated[list[int], SchemaDoc("Slash-separated wattages in printed order.")]
    ]
    sys_pwr: NotRequired[str]
    poe_pwr: NotRequired[str]
    sensors: NotRequired[dict[SensorName, SensorReading]]
    watts: NotRequired[int]


class PowerSource(TypedDict):
    """Power available from a source."""

    watts: int
    type: NotRequired[str]
    mode: NotRequired[str]


class ShowEnvironmentPowerAllResult(TypedDict):
    """Schema for 'show environment power all' parsed output."""

    power_supply: NotRequired[PowerSupplyEntry]
    power_supplies: NotRequired[dict[SupplyId, PowerSupplyEntry]]
    switch: NotRequired[str]
    available_poe_watts: NotRequired[int]
    power_sources: NotRequired[dict[SourceName, PowerSource]]


_ROW_PATTERN = re.compile(
    r"^(\d+[A-Z])\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\S+(?: \S+)*)\s{2,}"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\d+(?:/\d+)?|(?i:unknown|n/a))\s*$"
)


_TYPED_SUPPLY = re.compile(
    r"POWER SUPPLY(?:[ -]([A-Z]))?\s{2,}(\S+)\s+(\S+(?: \S+)*)"
    r"(?:\s{2,}(\d+)V)?"
)
_BUILT_IN = re.compile(r"(\d+)\s+(\S+)\s{2,}(\S+)")
_STATUS_ONLY = re.compile(r"(\d+[A-Z])\s+(\S+(?: \S+)*)")
_SUPPLY = re.compile(r"POWER SUPPLY-(\d+)\s+(\S+)\s+(\S+)\s+(.+?)\s+(\S+)\s+(\d+)")
_SENSOR = re.compile(r"PS-(\d+)\s+(\S+)\s+(\S+)\s+(.+)")


def _parse_supply(line: str) -> tuple[str | None, PowerSupplyEntry]:
    if match := _TYPED_SUPPLY.fullmatch(line):
        slot, kind, status, voltage = match.groups()
        entry = PowerSupplyEntry(type=kind, status=status)
        if voltage:
            entry["voltage_volts"] = int(voltage)
        return slot, entry
    if match := _BUILT_IN.fullmatch(line):
        return match[1], PowerSupplyEntry(pid=match[2], sys_pwr=match[3])
    if match := _STATUS_ONLY.fullmatch(line):
        return match[1], PowerSupplyEntry(status=match[2])
    if match := _SUPPLY.fullmatch(line):
        number, pid, serial, status, sys_pwr, watts = match.groups()
        return number, PowerSupplyEntry(
            pid=pid, serial=serial, status=status, sys_pwr=sys_pwr, watts=int(watts)
        )
    if match := _ROW_PATTERN.fullmatch(line):
        return match[1], _stack_supply(match)
    raise ValueError(f"Invalid power supply: {line}")


def _stack_supply(match: re.Match[str]) -> PowerSupplyEntry:
    _, pid, serial, status, sys_pwr, poe, watts = match.groups()
    entry = PowerSupplyEntry(status=status, sys_pwr=sys_pwr)
    if pid.lower() != "unknown":
        entry["pid"] = pid
    if serial.lower() != "unknown":
        entry["serial"] = serial
    if poe.lower() != "n/a":
        entry["poe_pwr"] = poe
    if "/" in watts:
        entry["watts_pair"] = [int(value) for value in watts.split("/")]
    elif watts.isdecimal():
        entry["watts"] = int(watts)
    return entry


def _add_sensor(match: re.Match[str], supplies: dict[str, PowerSupplyEntry]) -> None:
    number, name, status, reading = match.groups()
    if number not in supplies:
        msg = f"Missing power supply for sensor: {match[0]}"
        raise ValueError(msg)
    sensors = supplies[number].setdefault("sensors", {})
    if name in sensors:
        msg = f"Duplicate sensor: {match[0]}"
        raise ValueError(msg)
    sensors[name] = SensorReading(status=status, reading=reading)


_SOURCE_HEADER = re.compile(
    r"^\s*Power Source\s+Type\s+Power\(w\)\s+Mode\s*$", re.MULTILINE
)
_SOURCE = re.compile(
    r"(\S+(?: \S+)*)\s{2,}(?:(\S+(?: \S+)*)\s{2,})?(\d+)\(w\)(?:\s+(\S+(?: \S+)*))?"
)


def _source(match: re.Match[str]) -> tuple[str, PowerSource]:
    name, kind, watts, mode = match.groups()
    if INTERFACE_NAME_RE.fullmatch(name):
        name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    entry = PowerSource(watts=int(watts))
    if kind and kind.lower() not in {"none", "n/a", "-"}:
        entry["type"] = kind
    if mode and mode.lower() not in {"none", "n/a", "-"}:
        entry["mode"] = mode
    return name, entry


def _power_sources(output: str, result: ShowEnvironmentPowerAllResult) -> None:
    sources: dict[str, PowerSource] = {}
    for raw in output.splitlines():
        line = raw.strip()
        if (
            not line
            or _SOURCE_HEADER.fullmatch(line)
            or SEPARATOR_DASH_SPACE_RE.fullmatch(line)
        ):
            continue
        if match := re.fullmatch(r"PoE Power - Available:(\d+)\(w\)", line):
            if "available_poe_watts" in result:
                raise ValueError(f"Duplicate available power: {line}")
            result["available_poe_watts"] = int(match[1])
        elif match := _SOURCE.fullmatch(line):
            name, entry = _source(match)
            if name in sources:
                raise ValueError(f"Duplicate source: {line}")
            sources[name] = entry
        else:
            raise ValueError(f"Invalid power source: {line}")
    if sources:
        result["power_sources"] = sources


_HEADER = re.compile(
    r"SW\s+PID\s+Serial#.*|Pwr Supply\s+(?:PID|Type)\s+.*"
    r"|Sensor Name\s+Status\s+Reading"
)


def _read_supplies(output: str, result: ShowEnvironmentPowerAllResult) -> None:
    supplies: dict[str, PowerSupplyEntry] = {}
    for raw in output.splitlines():
        line = raw.strip()
        if (
            not line
            or line == "sh environment power all"
            or SEPARATOR_DASH_SPACE_RE.fullmatch(line)
            or _HEADER.fullmatch(line)
        ):
            continue
        if match := re.fullmatch(r"Switch:(\d+)", line):
            if "switch" in result or supplies:
                raise ValueError(f"Unexpected switch header: {line}")
            result["switch"] = match[1]
        elif match := _SENSOR.fullmatch(line):
            _add_sensor(match, supplies)
        else:
            key, entry = _parse_supply(line)
            if key in supplies or "power_supply" in result:
                raise ValueError(f"Duplicate power supply: {line}")
            if key is None:
                result["power_supply"] = entry
            else:
                supplies[key] = entry
    if supplies:
        result["power_supplies"] = supplies


@register(OS.CISCO_IOSXE, "show environment power")
@register(OS.CISCO_IOSXE, "show env power")
@register(OS.CISCO_IOSXE, "show environment power all")
@register(OS.CISCO_IOSXE, "show env power all")
@register(OS.CISCO_IOS, "show environment power all")
class ShowEnvironmentPowerAllParser(
    BaseParser[ShowEnvironmentPowerAllResult, "ShowEnvironmentPowerAllResultWithNulls"]
):
    """Parser for 'show environment power all' command.

    Example output:
        SW  PID                 Serial#     Status           Sys Pwr  PoE Pwr  Watts
        --  ------------------  ----------  ---------------  -------  -------  -----
        1A  PWR-C1-1100WAC      ABC123456AB  OK              Good     Good     1100
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentPowerAllResult:
        """Parse 'show environment power all' output.

        Args:
            output: Raw CLI output from 'show environment power all' command.

        Returns:
            Parsed data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        result = ShowEnvironmentPowerAllResult()
        if _SOURCE_HEADER.search(output):
            _power_sources(output, result)
        else:
            _read_supplies(output, result)
        if not (
            "power_supplies" in result
            or "power_supply" in result
            or "power_sources" in result
        ):
            raise ValueError("No power supply entries found in output")
        return result
