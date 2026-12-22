"""Parser for 'show pppoe statistics' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pppoe_statistics import (
        ShowPppoeStatisticsResultWithNulls,
    )

EventName = Annotated[str, SchemaDoc("PPPoE event name.")]
StatisticName = Annotated[str, SchemaDoc("PPPoE statistic name.")]


class PppoeCounterRow(TypedDict):
    """One PPPoE counter row."""

    name: str
    total: int
    since_cleared: int


class ShowPppoeStatisticsResult(TypedDict):
    """Schema for 'show pppoe statistics' parsed output."""

    pppoe_events: NotRequired[dict[EventName, PppoeCounterRow]]
    pppoe_statistics: NotRequired[dict[StatisticName, PppoeCounterRow]]


def _split_counter_row(line: str) -> tuple[str, int, int] | None:
    parts = line.split()
    if len(parts) < 3:
        return None
    try:
        total = int(parts[-2])
        cleared = int(parts[-1])
    except ValueError:
        return None
    name = " ".join(parts[:-2]).strip()
    if not name or name.startswith("---"):
        return None
    if re.match(r"^-+$", name):
        return None
    return name, total, cleared


class _PppoeAcc:
    """Mutable state for PPPoE statistics parse."""

    __slots__ = ("mode", "tables")

    def __init__(self) -> None:
        self.mode: str | None = None
        self.tables = ShowPppoeStatisticsResult()

    def feed(self, line: str) -> None:
        s = line.strip()
        if self._set_mode(s):
            return
        if self._skip_noise(s):
            return
        self._append_row(line)

    def _set_mode(self, s: str) -> bool:
        if "PPPoE Events" in s and "TOTAL" in s:
            self.mode = "events"
            self.tables.setdefault("pppoe_events", {})
            return True
        if "PPPoE Statistics" in s and "TOTAL" in s:
            self.mode = "stats"
            self.tables.setdefault("pppoe_statistics", {})
            return True
        return False

    def _skip_noise(self, s: str) -> bool:
        return (
            not s
            or set(s) <= {"-"}
            or s.startswith("Load for")
            or s.startswith("Time source")
        )

    def _append_row(self, line: str) -> None:
        sp = _split_counter_row(line)
        if not sp or not self.mode:
            return
        row = PppoeCounterRow(
            name=sp[0],
            total=sp[1],
            since_cleared=sp[2],
        )
        if self.mode == "events":
            self.tables["pppoe_events"][row["name"]] = row
        else:
            self.tables["pppoe_statistics"][row["name"]] = row

    def result(self) -> ShowPppoeStatisticsResult:
        if not any(self.tables.values()):
            msg = "No PPPoE statistics tables parsed"
            raise ValueError(msg)
        return self.tables


def _parse_pppoe_statistics(output: str) -> ShowPppoeStatisticsResult:
    acc = _PppoeAcc()
    for line in output.splitlines():
        acc.feed(line)
    return acc.result()


@register(OS.CISCO_IOSXE, "show pppoe statistics")
class ShowPppoeStatisticsParser(
    BaseParser[ShowPppoeStatisticsResult, "ShowPppoeStatisticsResultWithNulls"]
):
    """Parser for 'show pppoe statistics' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPppoeStatisticsResult:
        """Parse 'show pppoe statistics' output."""
        return _parse_pppoe_statistics(output)
