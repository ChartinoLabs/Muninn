"""Parse IOS-XE 'show redundancy linecard all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset, output_lines
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import CELL, add
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_redundancy_linecard_all import (
        ShowRedundancyLinecardAllResultWithNulls,
    )


SlotNumber = Annotated[str, SchemaDoc("Line card slot number.")]


class Linecard(TypedDict, total=False):
    """Local and peer state for a line card."""

    subslot: str
    lc_group: str
    my_state: str
    peer_state: str
    peer_slot: str
    peer_subslot: str
    role: str
    mode: str


class ShowRedundancyLinecardAllResult(TypedDict):
    """Line card redundancy information by slot."""

    slots: dict[SlotNumber, Linecard]


_FIELDS = {
    "slot": r"\d+",
    "subslot": NUMBER,
    "lc_group": NUMBER,
    "my_state": r"\S+(?: \S+)*",
    "peer_state": r"\S+(?: \S+)*",
    "peer_slot": CELL,
    "peer_subslot": NUMBER,
    "role": CELL,
    "mode": CELL,
}


def _linecard(raw: str, starts: list[int]) -> tuple[str, Linecard]:
    # Two-word states can leave only one space before the next column.
    values = re.split(r"\s{2,}| (?=\d+\s{2,})", raw.strip())
    if len(values) < 2:
        raise ValueError(f"Incomplete line card row: {raw}")
    if len(values) != len(_FIELDS):
        values = cells(raw, starts)
    entry = {}
    for (key, pattern), value in zip(_FIELDS.items(), values, strict=True):
        if key != "slot" and is_unset(value):
            continue
        if not re.fullmatch(pattern, value):
            raise ValueError(f"Invalid line card row: {raw}")
        entry[key] = value
    return entry.pop("slot"), cast(Linecard, entry)


@register(OS.CISCO_IOSXE, "show redundancy linecard all")
class ShowRedundancyLinecardAllParser(
    BaseParser[
        ShowRedundancyLinecardAllResult, "ShowRedundancyLinecardAllResultWithNulls"
    ]
):
    """Parse line card state and redundancy roles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyLinecardAllResult:
        """Omit unassigned groups and missing peer details."""
        slots: dict[str, Linecard] = {}
        starts: list[int] = []
        for raw in output_lines(output, "redundancy linecard all"):
            line = " ".join(raw.split())
            if line == "LC My Peer Peer Peer" or SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if line == "Slot Subslot Group State State Slot Subslot Role Mode":
                starts = [m.start() for m in re.finditer(r"\S+", raw)]
                continue
            if not starts:
                raise ValueError(f"Missing line card heading before: {raw}")
            slot, entry = _linecard(raw, starts)
            add(slots, slot, entry, raw.strip())
        if not slots:
            raise ValueError("Missing line card rows")
        return {"slots": slots}
