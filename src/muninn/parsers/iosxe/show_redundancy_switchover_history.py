"""Parse IOS-XE 'show redundancy switchover history' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset, output_lines
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_redundancy_switchover_history import (
        ShowRedundancySwitchoverHistoryResultWithNulls,
    )


class SwitchoverEntry(TypedDict):
    """One switchover in CLI order."""

    index: int
    previous_active: NotRequired[str]
    current_active: NotRequired[str]
    reason: NotRequired[str]
    time: NotRequired[str]


class ShowRedundancySwitchoverHistoryResult(TypedDict):
    """Ordered switchover history."""

    entries: list[SwitchoverEntry]


_ROW = re.compile(
    rf"(\d+)(?:\s{{1,12}}({NUMBER}))?(?:\s+({NUMBER}))?\s+"
    rf"(?:(.+?)\s+)?(\d+:\d+:\d+\s+.+|{MISSING})"
)
_HEADERS = {"Index Previous Current Switchover Switchover", "active active reason time"}


@register(OS.CISCO_IOSXE, "show redundancy switchover history")
class ShowRedundancySwitchoverHistoryParser(
    BaseParser[
        ShowRedundancySwitchoverHistoryResult,
        "ShowRedundancySwitchoverHistoryResultWithNulls",
    ]
):
    """Parse 'show redundancy switchover history' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancySwitchoverHistoryResult:
        """Preserve repeated transitions and their printed indices."""
        entries: list[SwitchoverEntry] = []
        seen: set[int] = set()
        for raw in output_lines(output, r"redundancy switchover history"):
            line = raw.strip()
            if (
                SEPARATOR_DASH_SPACE_RE.fullmatch(line)
                or " ".join(line.split()) in _HEADERS
            ):
                continue
            match = _ROW.fullmatch(line)
            if not match or int(match[1]) in seen:
                raise ValueError(f"Invalid or duplicate switchover: {line}")
            index, previous, current, reason, time = match.groups()
            seen.add(int(index))
            entry = SwitchoverEntry(index=int(index))
            if previous and not is_unset(previous):
                entry["previous_active"] = previous
            if current and not is_unset(current):
                entry["current_active"] = current
            if reason and not is_unset(reason):
                entry["reason"] = reason
            if time and not is_unset(time):
                entry["time"] = time
            entries.append(entry)
        if not entries:
            raise ValueError("No switchover history")
        return {"entries": entries}
