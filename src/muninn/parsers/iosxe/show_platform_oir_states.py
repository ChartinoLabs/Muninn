"""Parse IOS-XE platform OIR states."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_oir_states import (
        ShowPlatformOirStatesResultWithNulls,
    )


CardNumber = Annotated[str, SchemaDoc("Card number in the chassis.")]


class Card(TypedDict, total=False):
    """Card type, provisioning, and OIR state."""

    type: str
    provisioned: str
    state: str


class Fru(TypedDict, total=False):
    """Field-replaceable unit associated with a card."""

    fru_type: str
    fru_ports: int
    state: str


class ShowPlatformOirStatesResult(TypedDict):
    """Card and optional FRU state tables."""

    cards: dict[CardNumber, Card]
    configuration_register: str
    frus: NotRequired[dict[CardNumber, Fru]]


def _rows(lines: Lines, header: re.Match[str], third: str) -> Iterator[re.Match[str]]:
    lines.expect("=+")
    gaps = tuple(header.start(i) - 1 for i in (1, 2, 3))
    while lines.rows and not lines.next_line.startswith("Configuration register "):
        line = lines.rows.popleft()
        row = re.fullmatch(
            rf"(\d+)\s+({CELL})\s+({third})\s+(.+)", sparse_row(line, gaps)
        )
        if not row:
            raise ValueError(f"Invalid OIR row: {line}")
        yield row


def _frus(lines: Lines, header: re.Match[str]) -> dict[str, Fru]:
    frus: dict[str, Fru] = {}
    for row in _rows(lines, header, NUMBER):
        entry = Fru()
        if not is_unset(row[2]):
            entry["fru_type"] = row[2]
        if not is_unset(row[3]):
            entry["fru_ports"] = int(row[3])
        if not is_unset(row[4]):
            entry["state"] = row[4]
        add(frus, row[1], entry, row[0])
    if not frus:
        raise ValueError("Missing OIR FRU states")
    return frus


@register(OS.CISCO_IOSXE, "show platform oir states")
class ShowPlatformOirStatesParser(
    BaseParser[ShowPlatformOirStatesResult, "ShowPlatformOirStatesResultWithNulls"]
):
    """Parse platform OIR states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformOirStatesResult:
        """Read OIR states from the CLI output."""
        lines = Lines(output, "show platform oir states")
        header = lines.expect(r"Card #\s+(Type)\s+(Provisioned)\s+(State)")
        cards: dict[str, Card] = {}
        for row in _rows(lines, header, CELL):
            entry = Card()
            if not is_unset(row[2]):
                entry["type"] = row[2]
            if not is_unset(row[3]):
                entry["provisioned"] = row[3]
            if not is_unset(row[4]):
                entry["state"] = row[4]
            add(cards, row[1], entry, row[0])
        register_value = lines.expect(r"Configuration register is (\S+)")[1]
        if not cards:
            raise ValueError("Missing OIR card states")
        result = ShowPlatformOirStatesResult(
            cards=cards, configuration_register=register_value
        )
        if heading := lines.take(r"Card #\s+(FRU type)\s+(FRU ports)\s+(State)"):
            result["frus"] = _frus(lines, heading)
        lines.finish()
        return result
