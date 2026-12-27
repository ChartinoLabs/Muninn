"""Parse Huawei VRP 'display device' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import columns, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_device import DisplayDeviceResultWithNulls

SlotName = Annotated[str, SchemaDoc("Chassis slot number or position.")]
CardName = Annotated[str, SchemaDoc("Card position within the slot.")]


class Board(TypedDict):
    """Registration and operating state for a board."""

    type: NotRequired[str]
    online: NotRequired[str]
    power: NotRequired[str]
    registration: NotRequired[str]
    alarm: NotRequired[str]
    primary: NotRequired[str]
    configured_inactive: NotRequired[bool]


class Slot(TypedDict, total=False):
    """A slot may report the main board, individual cards, or both."""

    board: Board
    cards: dict[CardName, Board]


class DisplayDeviceResult(TypedDict):
    """Inventory grouped by slot and card position."""

    model: NotRequired[str]
    slots: dict[SlotName, Slot]


_FULL = "Slot Card Type Online Power Register Alarm Primary"
_CARDS = "Slot/Card Card-Type Online Power Register Alarm"


def _board(columns: list[str]) -> Board:
    model, *values = columns
    data: dict[str, str | bool] = {}
    if populated(model):
        data["type"] = model.removeprefix("*")
    if model.startswith("*"):
        data["configured_inactive"] = True
    keys = ("online", "power", "registration", "alarm", "primary")
    for key, value in zip(keys[: len(values)], values, strict=True):
        if populated(value) and value != "NA":
            data[key] = value
    return cast(Board, data)


def _read_slots(rows: list[str], heading: str, *, card_only: bool) -> dict[str, Slot]:
    slots: dict[str, Slot] = {}
    slot = ""
    for row in rows:
        # A long state can move the remaining columns. Keep parenthesized
        # model suffixes such as CMU(MPU 9) together when all cells are present.
        parts = re.split(r"\s+(?![^()]*\))", row.rstrip())
        if len(parts) != len(heading.split()):
            parts = columns(row, heading)
        if card_only:
            position = re.fullmatch(r"(\S+)/(\S+)", parts[0])
            if not position:
                raise ValueError(f"Invalid slot/card: {row}")
            slot, card = position.groups()
            values = parts[1:]
        elif not parts[0]:
            _, card, *values = parts
        else:
            slot, card, *values = parts
        if not re.fullmatch(r"[A-Za-z]*\d+", slot) or not any(values):
            raise ValueError(f"Invalid slot row: {row}")
        board = _board(values)
        if populated(card):
            cards = slots.setdefault(slot, {}).setdefault("cards", {})
            insert(cards, card, board, row)
        else:
            insert(slots, slot, Slot(board=board), row)
    return slots


@register(OS.HUAWEI_VRP, "display device card")
@register(OS.HUAWEI_VRP, "display device all")
@register(OS.HUAWEI_VRP, "display device")
class DisplayDeviceParser(
    BaseParser[DisplayDeviceResult, "DisplayDeviceResultWithNulls"]
):
    """Parse 'display device'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayDeviceResult:
        """Read the reported device data."""
        rows = lines(output, aligned=True)
        result = DisplayDeviceResult(slots={})
        if rows[0].strip() == "*: configured, unactived board":
            rows.pop(0)
        if rows and (
            heading := re.fullmatch(r"(?:(\S+)'s )?Device status:", rows[0].strip())
        ):
            if heading[1]:
                result["model"] = heading[1]
            rows.pop(0)
        header = " ".join(rows[0].split()) if rows else ""
        if header not in (_FULL, _CARDS) or len(rows) < 2:
            raise ValueError(f"Missing device table: {header}")
        result["slots"] = _read_slots(rows[1:], rows[0], card_only=header == _CARDS)
        return result
