"""Parse Extreme EXOS 'show slot' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    heading,
    insert,
    lines,
    number,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_slot import ShowSlotResultWithNulls

SlotName = Annotated[str, SchemaDoc("Slot label, such as Slot-1.")]


class Slot(TypedDict):
    """Installed and configured models and slot state."""

    type: NotRequired[str]
    configured: NotRequired[str]
    state: str
    ports: NotRequired[int]


class ShowSlotResult(TypedDict):
    """Slots including empty positions."""

    slots: dict[SlotName, Slot]


@register(OS.EXTREME_EXOS, "show slot")
class ShowSlotParser(BaseParser[ShowSlotResult, "ShowSlotResultWithNulls"]):
    """Parse 'show slot'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSlotResult:
        """Parse the output of 'show slot'."""
        rows = lines(output)
        data, tail = table(
            heading(rows, "Slots Type Configured State Ports"), r"-+(?:\s+-+){4}"
        )
        if tail:
            raise ValueError(f"Unexpected slot footer: {tail}")
        model, configured, state = (
            rows[0].index(label) for label in ("Type", "Configured", "State")
        )
        slots: dict[str, Slot] = {}
        for row in data:
            name = row[:model].strip()
            match = re.fullmatch(r"(.+?)(?:\s+(\S+))?", row[state:].strip())
            if not match or not re.fullmatch(r"Slot-\d+", name):
                raise ValueError(f"Invalid slot: {row}")
            entry = Slot(state=match[1])
            if populated(match[2]):
                entry["ports"] = number(match[2], row)
            if populated(value := row[model:configured].strip()):
                entry["type"] = value
            if populated(value := row[configured:state].strip()):
                entry["configured"] = value
            insert(slots, name, entry, row)
        return {"slots": slots}
