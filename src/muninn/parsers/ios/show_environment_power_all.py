"""Parser for 'show environment power all' command on IOS and IOS-XE."""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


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
    sensors: NotRequired[dict[str, SensorReading]]
    watts: NotRequired[int]


class ShowEnvironmentPowerAllResult(TypedDict):
    """Schema for 'show environment power all' parsed output."""

    power_supplies: dict[str, PowerSupplyEntry]
    switch: NotRequired[str]


_ROW_PATTERN = re.compile(
    r"^(\d+[A-Z])\s+"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(.+?)\s{2,}"
    r"(\S+)\s+"
    r"(\S+)\s+"
    r"(\d+)\s*$"
)


_ABSENT = re.compile(r"(\d+[A-Z])\s+Not Present")
_SUPPLY = re.compile(r"POWER SUPPLY-(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)")
_SENSOR = re.compile(r"PS-(\d+)\s+(\S+)\s+(\S+)\s+(.+)")


def _parse_supply(line: str) -> tuple[str, PowerSupplyEntry] | None:
    if match := _ABSENT.fullmatch(line):
        return match.group(1), {"status": "Not Present"}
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


@register(OS.CISCO_IOSXE, "show environment power all")
@register(OS.CISCO_IOSXE, "show env power all")
@register(OS.CISCO_IOS, "show environment power all")
class ShowEnvironmentPowerAllParser(BaseParser[ShowEnvironmentPowerAllResult]):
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
        result = ShowEnvironmentPowerAllResult(power_supplies={})
        supplies = result["power_supplies"]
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
                supplies[key] = entry

        if not supplies:
            msg = "No power supply entries found in output"
            raise ValueError(msg)
        return result
