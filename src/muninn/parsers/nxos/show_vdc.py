"""Parse 'show vdc' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.patterns import MAC_ADDRESS_COLON, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vdc import ShowVdcResultWithNulls


VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]


class VdcEntry(TypedDict):
    """Summary of a virtual device context."""

    name: str
    state: str
    mac_address: NotRequired[str]
    type: NotRequired[str]
    supported_linecards: NotRequired[list[str]]


class ShowVdcResult(TypedDict):
    """Switchwide mode and named VDCs by ID."""

    switchwide_mode: list[str]
    vdcs: dict[VdcId, VdcEntry]


_HEADER = "vdc_id vdc_name state mac type lc"
_ROW = re.compile(
    rf"(\d+)\s+(\S+)\s+(\S+)\s+({MAC_ADDRESS_COLON}|--?|N/A)\s+(\S+)(?:\s+(.+))?"
)


def _row(line: str, columns: list[int]) -> tuple[str, VdcEntry]:
    match = _ROW.fullmatch(line)
    if match:
        cells = list(match.groups(""))
        if columns and match.start(5) - match.start(4) == columns[5] - columns[3]:
            cells[4:] = ["", line[match.start(5) :]]
    elif columns and len(line) >= columns[-2]:
        # Preserve empty middle columns and names that fill the full width.
        cells = [
            line[start:end].strip()
            for start, end in zip(columns, [*columns[1:], len(line)], strict=True)
        ]
    else:
        raise ValueError(f"Invalid VDC row: {line}")
    number, name, state, mac, kind, cards = cells
    if (
        not number.isdecimal()
        or len(name.split()) != 1
        or not state
        or (not placeholder(mac) and not re.fullmatch(MAC_ADDRESS_COLON, mac))
    ):
        raise ValueError(f"Invalid VDC row: {line}")
    entry = VdcEntry(name=name, state=state)
    if not placeholder(mac):
        entry["mac_address"] = mac
    if not placeholder(kind):
        entry["type"] = kind
    if not placeholder(cards):
        entry["supported_linecards"] = cards.split()
    return number, entry


@register(OS.CISCO_NXOS, "show vdc")
class ShowVdcParser(BaseParser[ShowVdcResult, "ShowVdcResultWithNulls"]):
    """Read the VDC summary and supported line cards."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVdcResult:
        """Parse 'show vdc' output."""
        vdcs: dict[str, VdcEntry] = {}
        mode = None
        columns: list[int] = []
        rows = lines(output, "show vdc")
        for line in rows:
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if " ".join(line.split()) == _HEADER:
                columns = [line.index(label) for label in _HEADER.split()]
            elif line.startswith("Switchwide mode is "):
                if mode is not None:
                    raise ValueError(f"Duplicate switchwide mode: {line}")
                mode = line.split()[3:]
            else:
                if re.fullmatch(r"\d+\s+\S+", line):
                    line += " " + next(rows, "")
                number, entry = _row(line, columns)
                insert(vdcs, number, entry, line)
        if not vdcs or not mode:
            raise ValueError("Missing VDC summary")
        return ShowVdcResult(switchwide_mode=mode, vdcs=vdcs)
