"""Parse Huawei SmartAX display board serial-number output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    SlotId,
    cells,
    columns,
    insert,
    lines,
    number,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_board_serial_number import (
        DisplayBoardSerialNumberResultWithNulls,
    )


class Board(TypedDict, total=False):
    """Board identification, when the slot is populated."""

    board_name: str
    serial_number: str


class DisplayBoardSerialNumberResult(TypedDict):
    """Slot inventory."""

    slots: dict[SlotId, Board]


@register(OS.HUAWEI_SMARTAX, "display board serial-number")
class DisplayBoardSerialNumberParser(
    BaseParser[
        DisplayBoardSerialNumberResult, "DisplayBoardSerialNumberResultWithNulls"
    ]
):
    """Parse display board serial-number."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> DisplayBoardSerialNumberResult:
        """Read the reported board serial number data."""
        slots: dict[str, Board] = {}
        rows = lines(output, aligned=True)
        data = table(rows, "Solt ID Board Name Serial Number")
        starts = [0, rows[0].index("Board"), rows[0].index("Serial")]
        for row in data:
            slot, *values = cells(row, starts)
            number(slot, row)
            board = columns(row, values, ("board_name", "serial_number"))
            insert(slots, slot, cast(Board, board), row)
        return {"slots": slots}
