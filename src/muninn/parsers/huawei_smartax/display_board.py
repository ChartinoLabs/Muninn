"""Parse Huawei SmartAX display board output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    SlotId,
    insert,
    lines,
    match,
    present,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_board import (
        DisplayBoardResultWithNulls,
    )


class Board(TypedDict, total=False):
    """Slot contents, including slots without boards."""

    board_name: str
    status: str
    subtype0: str
    subtype1: str
    online_offline: str


class DisplayBoardResult(TypedDict):
    """Board status by slot."""

    slots: dict[SlotId, Board]


_HEADING = "SlotID BoardName Status SubType0 SubType1 Online/Offline"


def _board(row: str, starts: list[int]) -> Board:
    # Both subtype columns can be blank independently of Online/Offline.
    values = [
        row[start:end].strip()
        for start, end in zip(starts, [*starts[1:], len(row)], strict=True)
    ]
    # A full-width board name can touch the status column.
    separated = row[: starts[2]] + " " + row[starts[2] :]
    if separated.split() != [value for value in values if value]:
        raise ValueError(f"Invalid board row: {row}")
    keys = ("board_name", "status", "subtype0", "subtype1", "online_offline")
    return cast(
        Board,
        {
            key: value
            for key, value in zip(keys, values[1:], strict=True)
            if present(value)
        },
    )


@register(OS.HUAWEI_SMARTAX, "display board")
class DisplayBoardParser(BaseParser[DisplayBoardResult, "DisplayBoardResultWithNulls"]):
    """Parse display board."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayBoardResult:
        """Read the reported board data."""
        rows = lines(output)
        data = table(rows, _HEADING)
        starts = [m.start() for m in re.finditer(r"\S+", rows[0])]
        slots: dict[str, Board] = {}
        for row in data:
            slot = match(r"(\d+)(?:\s+.*)?", row)[1]
            insert(slots, slot, _board(row, starts), row)
        return {"slots": slots}
