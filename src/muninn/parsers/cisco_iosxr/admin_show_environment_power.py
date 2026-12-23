"""Parser for 'admin show environment power' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_environment_power import (
        AdminShowEnvironmentPowerResultWithNulls,
    )

SupplyLocation = Annotated[str, SchemaDoc("Power supply location.")]
PowerGroup = Annotated[str, SchemaDoc("Power group number.")]
PowerShelf = Annotated[str, SchemaDoc("Power shelf number.")]
ConsumerLocation = Annotated[str, SchemaDoc("Location of the component drawing power.")]


class PowerSupplyEntry(TypedDict):
    """Schema for a single power supply module."""

    supply_type: NotRequired[str]
    input_voltage: NotRequired[float]
    input_voltage_a: NotRequired[float]
    input_voltage_b: NotRequired[float]
    input_current: NotRequired[float]
    input_current_a: NotRequired[float]
    input_current_b: NotRequired[float]
    output_voltage: float
    output_current: float
    status: str
    power_group: NotRequired[int]
    power_shelf: NotRequired[int]


class PowerConsumerEntry(TypedDict):
    """Schema for a single power consumer (line card, RP, fabric, fan, etc.)."""

    card_type: NotRequired[str]
    power_allocated_watts: int
    power_used_watts: NotRequired[int]
    status: str


class PowerGroupTotals(TypedDict):
    """Schema for per-power-group input/output totals."""

    input_watts: int
    input_current_a: float
    input_current_b: float
    output_watts: int
    output_current: float


class PowerShelfTotals(TypedDict):
    """Schema for per-power-shelf input/output totals."""

    input_watts: int
    input_current: float
    output_watts: int
    output_current: float


class ChassisPowerSummary(TypedDict):
    """Schema for chassis-level power summary."""

    chassis_number: NotRequired[int]
    total_capacity_watts: NotRequired[int]
    total_required_watts: NotRequired[int]
    total_input_watts: NotRequired[int]
    total_output_watts: NotRequired[int]


class AdminShowEnvironmentPowerResult(TypedDict):
    """Schema for 'admin show environment power' parsed output."""

    chassis_summary: NotRequired[ChassisPowerSummary]
    power_supplies: NotRequired[dict[SupplyLocation, PowerSupplyEntry]]
    power_group_totals: NotRequired[dict[PowerGroup, PowerGroupTotals]]
    power_shelf_totals: NotRequired[dict[PowerShelf, PowerShelfTotals]]
    power_consumers: NotRequired[dict[ConsumerLocation, PowerConsumerEntry]]


@register(OS.CISCO_IOSXR, "admin show environment power")
class AdminShowEnvironmentPowerParser(
    BaseParser[
        AdminShowEnvironmentPowerResult, "AdminShowEnvironmentPowerResultWithNulls"
    ],
):
    """Parser for 'admin show environment power' on Cisco IOS-XR.

    Extracts chassis power summary, per-module power supply details,
    and per-slot power consumer information.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    # Chassis summary patterns
    _CHASSIS_HEADER = re.compile(
        r"CHASSIS LEVEL POWER INFO:\s*(\d+)",
    )
    _TOTAL_CAPACITY = re.compile(
        r"Total output power capacity.*?:\s+(\d+)W\s*\+\s+(\d+)W",
    )
    _TOTAL_REQUIRED = re.compile(
        r"Total output power required\s*:\s+(\d+)W",
    )
    _TOTAL_INPUT = re.compile(
        r"Total power input\s*:\s+(\d+)W",
    )
    _TOTAL_OUTPUT = re.compile(
        r"Total power output\s*:\s+(\d+)W",
    )

    # Power Group or Power Shelf header
    _POWER_SECTION = re.compile(r"^Power (Group|Shelf) (\d+):")

    # Per-group totals line, e.g.:
    # Total of Power Group 0:       686W/  ( 6.3/ 6.4)A     639W/ 52.8A
    _POWER_GROUP_TOTAL = re.compile(
        r"^Total of Power Group (?P<group>\d+):\s+"
        r"(?P<in_watts>\d+)W/\s*\(\s*(?P<in_amps_a>[\d.]+)/\s*(?P<in_amps_b>[\d.]+)\)A\s+"
        r"(?P<out_watts>\d+)W/\s*(?P<out_amps>[\d.]+)A",
    )

    # Per-shelf totals line, e.g.:
    # Total of Power Shelf 0:       686W/  6.3A     639W/ 52.8A
    _POWER_SHELF_TOTAL = re.compile(
        r"^Total of Power Shelf (?P<shelf>\d+):\s+"
        r"(?P<in_watts>\d+)W/\s*(?P<in_amps>[\d.]+)A\s+"
        r"(?P<out_watts>\d+)W/\s*(?P<out_amps>[\d.]+)A",
    )

    # Power supply module line, e.g.:
    #    0/PM0       3kW-DC      54.0/54.0   3.3/ 3.5    12.1     27.0    OK
    # Power shelves have one input, e.g.:
    #    0/PT0-PM0      -          0.0       0.0     0.0      0.0    NOT PRESENT
    _SUPPLY_LINE = re.compile(
        r"^\s+(?P<location>\d+/(?:PT\d+-)?PM\d+)\s+"
        r"(?P<type>\S+)\s+"
        r"(?P<vin>[\d.]+)(?:/\s*(?P<vin_b>[\d.]+))?\s+"
        r"(?P<iin>[\d.]+)(?:/\s*(?P<iin_b>[\d.]+))?\s+"
        r"(?P<vout>[\d.]+)\s+"
        r"(?P<iout>[\d.]+)\s+"
        r"(?P<status>\S.*)$",
    )

    # Power consumer line, e.g.:
    #    0/0          NC55-36X100G           902         504       ON
    #    0/1                 -                25           -       RESERVED
    # A used value can also be followed by "/-".
    _CONSUMER_LINE = re.compile(
        r"^\s+(?P<location>\S+)\s+"
        r"(?P<card_type>\S+)\s+"
        r"(?P<allocated>\d+)\s+"
        r"(?P<used>\d+|-)(?:/-)?\s+"
        r"(?P<status>\S+)\s*$",
    )

    @classmethod
    def _parse_chassis_summary(cls, output: str) -> ChassisPowerSummary:
        """Extract chassis-level power totals."""
        summary: ChassisPowerSummary = {}
        if match := cls._CHASSIS_HEADER.search(output):
            summary["chassis_number"] = int(match.group(1))

        if match := cls._TOTAL_CAPACITY.search(output):
            summary["total_capacity_watts"] = int(match.group(1)) + int(match.group(2))

        if match := cls._TOTAL_REQUIRED.search(output):
            summary["total_required_watts"] = int(match.group(1))

        if match := cls._TOTAL_INPUT.search(output):
            summary["total_input_watts"] = int(match.group(1))

        if match := cls._TOTAL_OUTPUT.search(output):
            summary["total_output_watts"] = int(match.group(1))

        return summary

    @classmethod
    def _parse_power_group_totals(
        cls,
        output: str,
    ) -> dict[str, PowerGroupTotals]:
        """Extract per-power-group input/output totals."""
        totals: dict[str, PowerGroupTotals] = {}

        for line in output.splitlines():
            match = cls._POWER_GROUP_TOTAL.match(line.strip())
            if not match:
                continue
            group = match.group("group")
            totals[group] = PowerGroupTotals(
                input_watts=int(match.group("in_watts")),
                input_current_a=float(match.group("in_amps_a")),
                input_current_b=float(match.group("in_amps_b")),
                output_watts=int(match.group("out_watts")),
                output_current=float(match.group("out_amps")),
            )

        return totals

    @classmethod
    def _parse_power_shelf_totals(cls, output: str) -> dict[str, PowerShelfTotals]:
        """Extract per-power-shelf input/output totals."""
        return {
            match["shelf"]: PowerShelfTotals(
                input_watts=int(match["in_watts"]),
                input_current=float(match["in_amps"]),
                output_watts=int(match["out_watts"]),
                output_current=float(match["out_amps"]),
            )
            for line in output.splitlines()
            if (match := cls._POWER_SHELF_TOTAL.match(line.strip()))
        }

    @staticmethod
    def _supply_entry(match: re.Match[str]) -> PowerSupplyEntry:
        """Build one supply from its row."""
        entry = PowerSupplyEntry(
            output_voltage=float(match["vout"]),
            output_current=float(match["iout"]),
            status=match["status"].strip(),
        )
        if match["type"] != "-":
            entry["supply_type"] = match["type"]
        if match["vin_b"]:
            entry["input_voltage_a"] = float(match["vin"])
            entry["input_voltage_b"] = float(match["vin_b"])
        else:
            entry["input_voltage"] = float(match["vin"])
        if match["iin_b"]:
            entry["input_current_a"] = float(match["iin"])
            entry["input_current_b"] = float(match["iin_b"])
        else:
            entry["input_current"] = float(match["iin"])
        return entry

    @classmethod
    def _parse_power_supplies(
        cls,
        output: str,
    ) -> dict[str, PowerSupplyEntry]:
        """Extract per-module power supply entries."""
        supplies: dict[str, PowerSupplyEntry] = {}
        section: tuple[str, int] | None = None

        for line in output.splitlines():
            if "Card Type" in line:
                break
            if header := cls._POWER_SECTION.match(line.strip()):
                section = header[1], int(header[2])
            elif line.strip().startswith("Total of Power "):
                section = None
            elif match := cls._SUPPLY_LINE.match(line):
                entry = supplies[match["location"]] = cls._supply_entry(match)
                if section and section[0] == "Group":
                    entry["power_group"] = section[1]
                elif section:
                    entry["power_shelf"] = section[1]
            elif re.match(r"\s*\d+/\S+\s+\S", line):
                msg = f"Unreadable power supply: {line.strip()}"
                raise ValueError(msg)

        return supplies

    @classmethod
    def _parse_power_consumers(
        cls,
        output: str,
    ) -> dict[str, PowerConsumerEntry]:
        """Extract per-slot power consumer entries."""
        consumers: dict[str, PowerConsumerEntry] = {}

        # Find the consumer table by locating its header
        in_consumer_table = False
        separator_seen = False

        for line in output.splitlines():
            stripped = line.strip()

            # Detect consumer table header (Location / Card Type / ...)
            if "Location" in stripped and "Card Type" in stripped:
                in_consumer_table = True
                separator_seen = False
                continue

            if not in_consumer_table:
                continue

            # Wait for the separator line after the multi-line header
            if not separator_seen:
                if stripped.startswith("==="):
                    separator_seen = True
                continue

            match = cls._CONSUMER_LINE.match(line)
            if not match:
                if re.match(r"\s*\d+/\S+\s+\S", line):
                    msg = f"Unreadable card power: {stripped}"
                    raise ValueError(msg)
                continue

            location = match.group("location")
            card_type = match.group("card_type")
            used_str = match.group("used")

            entry = PowerConsumerEntry(
                power_allocated_watts=int(match.group("allocated")),
                status=match.group("status"),
            )

            if card_type != "-":
                entry["card_type"] = card_type

            if used_str != "-":
                entry["power_used_watts"] = int(used_str)

            consumers[location] = entry

        return consumers

    @classmethod
    def parse(cls, output: str) -> AdminShowEnvironmentPowerResult:
        """Parse 'admin show environment power' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed power environment information including chassis summary,
            power supply details, and power consumer data.

        Raises:
            ValueError: If no power supply or consumer data is found.
        """
        chassis_summary = cls._parse_chassis_summary(output)
        power_supplies = cls._parse_power_supplies(output)
        power_group_totals = cls._parse_power_group_totals(output)
        power_consumers = cls._parse_power_consumers(output)

        if not power_supplies and not power_consumers:
            msg = "No power supply or consumer data found in output"
            raise ValueError(msg)

        result: AdminShowEnvironmentPowerResult = {}
        if chassis_summary:
            result["chassis_summary"] = chassis_summary
        if power_supplies or re.search(r"Power\s+Supply\s+-+Input", output):
            result["power_supplies"] = power_supplies
        if power_group_totals:
            result["power_group_totals"] = power_group_totals
        if shelf_totals := cls._parse_power_shelf_totals(output):
            result["power_shelf_totals"] = shelf_totals
        if power_consumers or any(
            "Location" in line and "Card Type" in line for line in output.splitlines()
        ):
            result["power_consumers"] = power_consumers
        return result
