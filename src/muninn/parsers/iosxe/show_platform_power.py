"""Parse IOS-XE platform power."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_platform import SlotId, SubslotNumber
from muninn.parsers.iosxe._columns import MISSING, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_power import ShowPlatformPowerResultWithNulls


class Allocation(TypedDict):
    """Power allocation of a slot or subslot."""

    type: NotRequired[str]
    state: NotRequired[str]
    allocation_w: NotRequired[float]


class PowerSlot(Allocation):
    """Chassis slot and any associated subslots."""

    subslots: NotRequired[dict[SubslotNumber, Allocation]]


class Supply(TypedDict):
    """Power supply capacity and load."""

    type: NotRequired[str]
    state: NotRequired[str]
    capacity_w: NotRequired[float]
    load_w: NotRequired[float]


class ShowPlatformPowerResult(TypedDict):
    """Chassis power budget and per-slot power use."""

    chassis_type: str
    slots: dict[SlotId, PowerSlot]
    power_supplies: dict[SlotId, Supply]
    total_load_w: NotRequired[float]
    total_capacity_w: NotRequired[float]
    load_capacity_percent: NotRequired[float]
    power_capacity_w: NotRequired[float]
    redundant_allocation_w: NotRequired[float]
    fan_allocation_w: NotRequired[float]
    fru_allocation_w: NotRequired[float]
    excess_power_in_reserve_w: NotRequired[float]
    excess_percent: NotRequired[float]
    power_redundancy_mode: str
    power_allocation_status: str


_WATTS = rf"(\d+(?:\.\d+)?|{MISSING})"
_HEADER = r"Slot\s+Type\s+State\s+"
_POWER = _WATTS + " W"


def _power_row(lines: Lines, *, supply: bool = False) -> re.Match[str] | None:
    line = lines.next_line
    if not re.match(r"[A-Za-z]*\d+(?:/\d+)?\s", line):
        return None
    if supply:
        pattern = r"(\w+)\s+(\S+)\s+(\S.*?)\s+" + _WATTS + r"\s+" + _WATTS
    else:
        pattern = r"(\w+)(?:/(\d+))?\s+(\S+)\s+(\S.*?)\s+" + _WATTS
    # Subslots lose one space of indentation when Lines strips the row.
    indent = int("/" in line.split()[0])
    starts = [10 - indent, 30 - indent, 52 - indent]
    if supply:
        starts.append(65)
    if all(not line[i - 1 : i].strip() for i in starts):
        ends = [*starts, len(line)]
        cells = [line[i:j].strip() for i, j in zip([0, *starts], ends, strict=True)]
        if not cells[1] or not cells[2] or not re.fullmatch(pattern, line):
            line = " ".join(cell or "-" for cell in cells)
    if not (row := re.fullmatch(pattern, line)):
        raise ValueError(f"Invalid power row: {lines.next_line}")
    lines.rows.popleft()
    return row


def _slots(lines: Lines) -> dict[str, PowerSlot]:
    lines.expect(_HEADER + r"Allocation\(W\)")
    lines.expect(r"[-\s]+")
    slots: dict[str, PowerSlot] = {}
    while row := _power_row(lines):
        entry = PowerSlot()
        if not is_unset(row[3]):
            entry["type"] = row[3]
        if not is_unset(row[4]):
            entry["state"] = row[4]
        if not is_unset(row[5]):
            entry["allocation_w"] = float(row[5])
        if row[2] is None:
            add(slots, row[1], entry, row[0])
        elif row[1] in slots:
            add(slots[row[1]].setdefault("subslots", {}), row[2], entry, row[0])
        else:
            raise ValueError(f"Missing parent slot: {row[0]}")
    if not slots:
        raise ValueError(f"Expected power allocations, got: {lines.next_line}")
    return slots


def _supplies(lines: Lines) -> dict[str, Supply]:
    lines.expect(_HEADER + r"Capacity \(W\)\s+Load \(W\)")
    lines.expect(r"[-\s]+")
    supplies: dict[str, Supply] = {}
    while row := _power_row(lines, supply=True):
        entry = Supply()
        if not is_unset(row[2]):
            entry["type"] = row[2]
        if not is_unset(row[3]):
            entry["state"] = row[3]
        if not is_unset(row[4]):
            entry["capacity_w"] = float(row[4])
        if not is_unset(row[5]):
            entry["load_w"] = float(row[5])
        add(supplies, row[1], entry, row[0])
    if not supplies:
        raise ValueError(f"Expected power supplies, got: {lines.next_line}")
    return supplies


@register(OS.CISCO_IOSXE, "show platform power")
class ShowPlatformPowerParser(
    BaseParser[ShowPlatformPowerResult, "ShowPlatformPowerResultWithNulls"]
):
    """Parse platform power."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformPowerResult:
        """Read power from the CLI output."""
        lines = Lines(output, "show platform power")
        chassis = lines.expect(r"Chassis type:\s*(\S+)")[1]
        slots = _slots(lines)
        supplies = _supplies(lines)
        total = lines.expect(
            r"Total load: "
            + _POWER
            + ", total capacity: "
            + _POWER
            + r"\. Load / Capacity is "
            + _WATTS
            + "%"
        )
        capacity = lines.expect(r"Power capacity:\s+" + _POWER)
        redundant = lines.expect(r"Redundant allocation:\s+" + _POWER)
        fan = lines.expect(r"Fan allocation:\s+" + _POWER)
        fru = lines.expect(r"FRU allocation:\s+" + _POWER)
        lines.expect("-+")
        reserve = lines.expect(r"Excess Power in Reserve:\s+" + _POWER)
        excess = lines.expect(r"Excess / \(Capacity - Redundant\) is " + _WATTS + "%")
        mode = lines.expect(r"Power Redundancy Mode:\s+(.+)")
        status = lines.expect(r"Power Allocation Status:\s+(.+)")
        lines.finish()
        result = ShowPlatformPowerResult(
            chassis_type=chassis,
            slots=slots,
            power_supplies=supplies,
            power_redundancy_mode=mode[1],
            power_allocation_status=status[1],
        )
        for field, value in (
            ("total_load_w", total[1]),
            ("total_capacity_w", total[2]),
            ("load_capacity_percent", total[3]),
            ("power_capacity_w", capacity[1]),
            ("redundant_allocation_w", redundant[1]),
            ("fan_allocation_w", fan[1]),
            ("fru_allocation_w", fru[1]),
            ("excess_power_in_reserve_w", reserve[1]),
            ("excess_percent", excess[1]),
        ):
            if not is_unset(value):
                cast(dict, result)[field] = float(value)
        return result
