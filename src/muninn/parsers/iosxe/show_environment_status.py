"""Parser for 'show environment status' command on IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_environment_status import (
        ShowEnvironmentStatusResultWithNulls,
    )

FanIndex = Annotated[str, SchemaDoc("Fan number in the Fan States heading.")]
SupplyLabel = Annotated[str, SchemaDoc("Power supply label, such as `PS1`.")]
TrayLabel = Annotated[
    str, SchemaDoc("Fan tray or module label, such as `FT1` or `FM0`.")
]


class PowerSupplyFanEntry(TypedDict):
    """Schema for a fan state within a power supply or fan tray."""

    status: str


class PowerSupplyEntry(TypedDict):
    """Schema for a single power supply entry."""

    model: str
    type: NotRequired[str]
    capacity_watts: NotRequired[int]
    status: str
    fans: NotRequired[dict[FanIndex, PowerSupplyFanEntry]]


class FanTrayEntry(TypedDict):
    """Schema for a single fan tray entry."""

    status: str
    fans: NotRequired[dict[FanIndex, PowerSupplyFanEntry]]


class SwitchEnvironment(TypedDict):
    """Schema for environment status of a single switch."""

    power_supplies: NotRequired[dict[SupplyLabel, PowerSupplyEntry]]
    fan_trays: NotRequired[dict[TrayLabel, FanTrayEntry]]
    absent_power_supplies: NotRequired[list[str]]


class ShowEnvironmentStatusResult(TypedDict):
    """Schema for 'show environment status' parsed output."""

    switches: dict[SwitchNumber, SwitchEnvironment]


STATUS_ROW = re.compile(
    r"Switch:\d+$|(?:Power|Fan)\s+Fan States$|Supply\s+Model No\s+|Tray\s+Status\s+"
    r"|(?:PS|F[TM])\d+\s+"
)


_PS_ROW = (
    r"(PS\d+)\s+(Not Present|\S+(?: \S+)*(?=\s{2,})|\S+)\s+"
    r"(\S+)\s+(\S+?)(?:\s*W)?\s+(\S+)\s+(?P<fans>.+)"
)


def _available(value: str) -> bool:
    return not is_unset(value) and value.lower() != "n.a."


def _columns(lines: Lines, heading: str) -> tuple[list[str], list[int]]:
    header = lines.expect(heading + r"\s+(\d+(?:\s+\d+)*)")
    numbers = header[1].split()
    if len(set(numbers)) != len(numbers):
        raise ValueError(f"Duplicate fan column: {header[0]}")
    starts = [m.start() for m in re.finditer(r"Model No|\S+", header[0])]
    return numbers, starts


def _table_rows(
    lines: Lines, label: str, pattern: str, starts: list[int]
) -> Iterator[re.Match[str]]:
    """Use the printed column positions for blank cells, including the last fan."""
    while re.match(label, lines.next_line):
        line = lines.rows.popleft()
        text = line
        if len(line) > starts[1] and all(
            not line[i - 1 : i].strip() for i in starts[1:]
        ):
            cells = [
                line[i:j].strip()
                for i, j in zip(starts, [*starts[1:], len(line)], strict=True)
            ]
            if not all(cells):
                text = "  ".join(cell or "--" for cell in cells)
        row = re.fullmatch(pattern, text)
        if not row:
            raise ValueError(f"Invalid environment row: {line}")
        yield row


def _fans(numbers: list[str], row: re.Match[str]) -> dict[str, PowerSupplyFanEntry]:
    states = row["fans"].split()
    if len(states) != len(numbers):
        raise ValueError(f"Invalid fan states: {row[0]}")
    return {
        number: PowerSupplyFanEntry(status=state)
        for number, state in zip(numbers, states, strict=True)
        if _available(state)
    }


def _supplies(lines: Lines, switch: SwitchEnvironment) -> None:
    numbers, starts = _columns(lines, r"Supply\s+Model No\s+Type\s+Capacity\s+Status")
    supplies = switch.setdefault("power_supplies", {})
    seen = set()
    for row in _table_rows(lines, r"PS\d+\b", _PS_ROW, starts):
        if row[1] in seen:
            raise ValueError(f"Repeated power supply: {row[0]}")
        seen.add(row[1])
        fans = _fans(numbers, row)
        if row[2] == "Not Present" and not _available(row[5]):
            if fans or _available(row[3]) or _available(row[4]):
                raise ValueError(f"Unexpected data for absent supply: {row[0]}")
            switch.setdefault("absent_power_supplies", []).append(row[1])
            continue
        if not _available(row[2]) or not _available(row[5]):
            raise ValueError(f"Missing supply model or status: {row[0]}")
        supply = PowerSupplyEntry(model=row[2], status=row[5])
        if _available(row[3]):
            supply["type"] = row[3]
        if _available(row[4]):
            if not row[4].isdecimal():
                raise ValueError(f"Invalid power capacity: {row[0]}")
            supply["capacity_watts"] = int(row[4])
        if fans:
            supply["fans"] = fans
        supplies[row[1]] = supply


def read_status(lines: Lines) -> SwitchEnvironment:
    """Read one set of supply and tray tables shared with show environment all."""
    switch = SwitchEnvironment()
    if lines.take(r"Power\s+Fan States"):
        _supplies(lines, switch)
    if lines.take(r"Fan\s+Fan States"):
        numbers, starts = _columns(lines, r"Tray\s+Status")
        trays = switch.setdefault("fan_trays", {})
        seen = set()
        pattern = r"(F[TM]\d+)\s+(\S+)\s+(?P<fans>.+)"
        for row in _table_rows(lines, r"F[TM]\d+\b", pattern, starts):
            if row[1] in seen:
                raise ValueError(f"Repeated fan tray: {row[0]}")
            seen.add(row[1])
            fans = _fans(numbers, row)
            if not _available(row[2]):
                if fans:
                    raise ValueError(f"Missing tray status: {row[0]}")
                continue
            tray = FanTrayEntry(status=row[2])
            if fans:
                tray["fans"] = fans
            trays[row[1]] = tray
    if not switch:
        raise ValueError(f"Expected environment status table: {lines.next_line}")
    return switch


@register(OS.CISCO_IOSXE, "show environment status")
class ShowEnvironmentStatusParser(
    BaseParser[ShowEnvironmentStatusResult, "ShowEnvironmentStatusResultWithNulls"]
):
    """Parser for 'show environment status' command.

    Example output::

        Power                                                    Fan States
        Supply  Model No              Type  Capacity  Status     0     1
        ------  --------------------  ----  --------  ---------  -----------
        PS1     C9K-PWR-1500WAC-R     ac    1500 W    active     good  n.a.
        PS2     C9K-PWR-1500WAC-R     ac    1500 W    active     good  n.a.

        Fan                 Fan States
        Tray    Status      0     1
        ------  ----------  -----------
        FT1     active      good  good
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentStatusResult:
        """Parse 'show environment status' output.

        Args:
            output: Raw CLI output from 'show environment status' command.

        Returns:
            Parsed environment status data keyed by switch number.

        Raises:
            ValueError: If no environment data is found.
        """
        rows = [line.strip() for line in output.splitlines()]
        lines = Lines.from_rows([line for line in rows if STATUS_ROW.match(line)])
        switches: dict[str, SwitchEnvironment] = {}
        if not lines.next_line.startswith("Switch:"):
            switches["1"] = read_status(lines)
        while header := lines.take(r"Switch:(\d+)"):
            add(switches, header[1], read_status(lines), header[0])
        lines.finish()
        if not switches:
            raise ValueError("Missing environment status")
        return ShowEnvironmentStatusResult(switches=switches)
