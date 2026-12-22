"""Parser for 'show environment power all' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_environment_power_all import (
        ShowEnvironmentPowerAllResultWithNulls,
    )

SensorName = Annotated[str, SchemaDoc("Sensor name.")]
SupplyId = Annotated[
    str,
    SchemaDoc("Power supply number or switch number and slot letter, such as `1A`."),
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
    status: str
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

    power_supplies: NotRequired[dict[SupplyId, PowerSupplyEntry]]
    switch: NotRequired[str]
    available_poe_watts: NotRequired[int]
    power_sources: NotRequired[dict[SourceName, PowerSource]]


_ROW_PATTERN = re.compile(
    r"^(\d+[A-Z])\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(.+?)\s{2,}"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\d+)\s*$"
)


_STATUS_ONLY = re.compile(r"(\d+[A-Z])\s+(Not Present|[A-Za-z][\w-]*)")
_SUPPLY = re.compile(r"POWER SUPPLY-(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)")
_SENSOR = re.compile(r"PS-(\d+)\s+(\S+)\s+(\S+)\s+(.+)")


def _parse_supply(line: str) -> tuple[str, PowerSupplyEntry] | None:
    if match := _STATUS_ONLY.fullmatch(line):
        return match.group(1), {"status": match[2]}
    if match := _SUPPLY.fullmatch(line):
        number, pid, serial, status, sys_pwr, watts = match.groups()
        return number, PowerSupplyEntry(
            pid=pid,
            serial=serial,
            status=status.strip(),
            sys_pwr=sys_pwr,
            watts=int(watts),
        )
    if match := _ROW_PATTERN.fullmatch(line):
        sw, pid, serial, status, sys_pwr, poe, watts = match.groups()
        entry = PowerSupplyEntry(
            pid=pid,
            serial=serial,
            status=status.strip(),
            sys_pwr=sys_pwr,
            watts=int(watts),
        )
        if poe.lower() != "n/a":
            entry["poe_pwr"] = poe
        return sw, entry
    return None


def _add_sensor(match: re.Match[str], supplies: dict[str, PowerSupplyEntry]) -> None:
    number, name, status, reading = match.groups()
    if number not in supplies:
        msg = f"Missing power supply {number}"
        raise ValueError(msg)
    sensors = supplies[number].setdefault("sensors", {})
    if name in sensors:
        msg = f"Duplicate sensor: {match[0]}"
        raise ValueError(msg)
    sensors[name] = SensorReading(status=status, reading=reading)


_SOURCE = re.compile(
    r"(\S+(?: \S+)*)\s{2,}(?:(\S+(?: \S+)*)\s{2,})?(\d+)\(w\)(?:\s+(\S+(?: \S+)*))?"
)


def _power_sources(output: str, result: ShowEnvironmentPowerAllResult) -> None:
    sources: dict[str, PowerSource] = {}
    for raw in output.splitlines():
        line = raw.strip()
        if match := re.fullmatch(r"PoE Power - Available:(\d+)\(w\)", line):
            result["available_poe_watts"] = int(match[1])
        elif match := _SOURCE.fullmatch(line):
            name, kind, watts, mode = match.groups()
            if INTERFACE_NAME_RE.fullmatch(name):
                name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            if name in sources:
                raise ValueError(f"Duplicate source {name}")
            entry = PowerSource(watts=int(watts))
            if kind and kind.lower() not in {"none", "n/a", "-"}:
                entry["type"] = kind
            if mode and mode.lower() not in {"none", "n/a", "-"}:
                entry["mode"] = mode
            sources[name] = entry
        elif line.startswith("PoE Power - Available") or re.match(
            r"(?!Power Source\s)\S+(?: \S+)*\s{2,}(?:\S+\s{2,}|.*\(w\))", line
        ):
            raise ValueError(f"Invalid power source: {line}")
    if sources:
        result["power_sources"] = sources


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
        supplies: dict[str, PowerSupplyEntry] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if match := re.fullmatch(r"Switch:(\d+)", line):
                if "switch" in result or supplies:
                    msg = "Unexpected switch header"
                    raise ValueError(msg)
                result["switch"] = match.group(1)
            elif match := _SENSOR.fullmatch(line):
                _add_sensor(match, supplies)
            elif parsed := _parse_supply(line):
                key, entry = parsed
                # A status-only extension must not overwrite a previously parsed slot.
                if (
                    key not in supplies
                    or len(entry) > 1
                    or entry["status"] == "Not Present"
                ):
                    supplies[key] = entry

        if supplies:
            result["power_supplies"] = supplies
        else:
            _power_sources(output, result)
        if not supplies and not result.get("power_sources"):
            msg = "No power supply entries found in output"
            raise ValueError(msg)
        return result
