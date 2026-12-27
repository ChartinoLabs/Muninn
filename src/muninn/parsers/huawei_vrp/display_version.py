"""Parse Huawei VRP 'display version' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import blocks, count, insert, lines, yes_no
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_version import DisplayVersionResultWithNulls

BoardKind = Annotated[str, SchemaDoc("Board type, such as MPU or LPU.")]
SlotId = Annotated[str, SchemaDoc("Board slot number.")]
CardId = Annotated[str, SchemaDoc("Subcard identifier, such as PIC2.")]
Component = Annotated[str, SchemaDoc("Component whose version is reported.")]
Memory = Annotated[str, SchemaDoc("Memory bank, such as Flash 0.")]


class Card(TypedDict, total=False):
    """Subcard identification and versions."""

    model: str
    startup_time: str
    versions: dict[Component, str]


class Board(TypedDict, total=False):
    """Board identity, role, uptime, memory and component versions."""

    role: str
    uptime: str
    startup_time: str
    model: str
    board_type: str
    support_poe: bool
    slot_quantity: dict[BoardKind, int]
    memory_mb: dict[Memory, int]
    memory_kb: dict[Memory, int]
    versions: dict[Component, str]
    cpu_versions: dict[Component, str]
    npu_versions: dict[Component, str]
    cards: dict[CardId, Card]


class DisplayVersionResult(TypedDict):
    """VRP release, system uptime and installed board information."""

    version: str
    product: str
    software_version: str
    model: str
    uptime: str
    patch_version: NotRequired[str]
    boards: NotRequired[dict[BoardKind, Board]]
    slots: NotRequired[dict[BoardKind, dict[SlotId, Board]]]


_RELEASE = re.compile(r"VRP \(R\) software, Version (\S+) \((.+) (\S+)\)")
_SYSTEM = re.compile(r"(?:HUAWEI|Huawei|Quidway) (.+?) uptime is (.+)")
_UPTIME = re.compile(
    r"(\S+)\s+(?:\((\S+)\)\s+)?(\d+)(?:\((\S+)\))?\s*:\s*uptime is (.+)"
)
_POSITION = re.compile(r"([A-Za-z]+)\s*(\d+)(?:'s)? version information:")
_INFO = re.compile(r"(.+?) version information\s*:?")
_CARD = re.compile(r"(\S+): (\S+) version information")
_START = re.compile(r"StartupTime\s*:?\s*(\S+ \S+|--?|N/A)")
_VERSION = re.compile(r"(.+?) Version\s*:\s*(.+)")
_MEMORY = re.compile(r"(.+?) Memory Size\s*:\s*(\S+?)(?:\s*([MK]) bytes)?")
_QUANTITY = re.compile(r"(\S+) Slot Quantity\s*:\s*(\S+)")


def _system(rows: list[str]) -> DisplayVersionResult:
    if len(rows) < 4 or rows[0] != "Huawei Versatile Routing Platform Software":
        raise ValueError(f"Missing VRP banner: {rows[:1]}")
    release = _RELEASE.fullmatch(rows[1])
    uptime = _SYSTEM.fullmatch(rows[3])
    if not release or not uptime or not rows[2].startswith("Copyright (C) "):
        raise ValueError(f"Invalid software information: {rows[1:4]}")
    result = DisplayVersionResult(
        version=release[1],
        product=release[2],
        software_version=release[3],
        model=uptime[1],
        uptime=uptime[2],
    )
    del rows[:4]
    if rows and (patch := re.fullmatch(r"Patch Version:\s*(.+)", rows[0])):
        if populated(patch[1]):
            result["patch_version"] = patch[1]
        rows.pop(0)
    return result


def _slot(result: DisplayVersionResult, kind: str, slot: str, line: str) -> Board:
    board = Board()
    slots = result.setdefault("slots", {}).setdefault(kind, {})
    insert(slots, slot, board, line)
    return board


def _attribute(board: Board, line: str) -> None:
    if memory := _MEMORY.fullmatch(line):
        size = count(memory[2], line)
        if size is None:
            return
        if not memory[3]:
            raise ValueError(f"Missing memory unit: {line}")
        banks = (
            board.setdefault("memory_mb", {})
            if memory[3] == "M"
            else board.setdefault("memory_kb", {})
        )
        insert(banks, memory[1], size, line)
    elif quantity := _QUANTITY.fullmatch(line):
        if (value := count(quantity[2], line)) is not None:
            insert(board.setdefault("slot_quantity", {}), quantity[1], value, line)
    elif match := re.fullmatch(
        r"(Board Type|If Supporting PoE|Support PoE)\s*:\s*(.*)", line
    ):
        key = "board_type" if match[1] == "Board Type" else "support_poe"
        if populated(match[2]):
            value = match[2] if key == "board_type" else yes_no(match[2], line)
            insert(cast(dict, board), key, value, line)
    elif line != "Host processor :":
        raise ValueError(f"Unrecognized board field: {line}")


def _versions(board: Board, rows: list[str]) -> None:
    # A CX600 IPU reports FPGA twice, first for the CPU and then the NPU.
    section = "versions"
    for line in rows:
        if start := _START.fullmatch(line):
            if populated(start[1]):
                insert(cast(dict, board), "startup_time", start[1], line)
        elif info := _INFO.fullmatch(line):
            insert(cast(dict, board), "model", info[1], line)
        elif version := _VERSION.fullmatch(line):
            component, value = version.groups()
            if component in ("CPU PCB", "NPU PCB"):
                section = component.split()[0].lower() + "_versions"
                component = "PCB"
            if populated(value):
                insert(
                    cast(dict, board).setdefault(section, {}), component, value, line
                )
        else:
            _attribute(board, line)


def _board(board: Board, rows: list[str]) -> None:
    split = next((i for i, row in enumerate(rows) if _CARD.fullmatch(row)), len(rows))
    _versions(board, rows[:split])
    for heading, data in blocks(rows[split:], _CARD):
        card = Card(model=heading[2])
        insert(board.setdefault("cards", {}), heading[1], card, heading[0])
        for row in data:
            if start := _START.fullmatch(row):
                if populated(start[1]):
                    insert(cast(dict, card), "startup_time", start[1], row)
            elif version := _VERSION.fullmatch(row):
                if populated(version[2]):
                    insert(card.setdefault("versions", {}), version[1], version[2], row)
            else:
                raise ValueError(f"Invalid subcard row: {row}")


def _is_group(title: str, following: str) -> bool:
    # Only a matching group heading can be elided. A model can be the
    # last line of a board without any component versions.
    match = _UPTIME.fullmatch(following) or _POSITION.fullmatch(following)
    return bool(match and (match[1] == "Slot" or match[1].lower() == title.lower()))


def _section_rows(rows: list[str]) -> list[str]:
    # Bare headings introduce numbered boards on VRP 8. In VRP 5 the
    # same heading after the uptime introduces the board's own versions.
    data = []
    board_type = ""
    for i, line in enumerate(rows):
        following = rows[i + 1] if i + 1 < len(rows) else ""
        if slot := _UPTIME.fullmatch(line):
            board_type = slot[1]
        heading = _INFO.fullmatch(line)
        if heading and not _POSITION.fullmatch(line):
            if _is_group(heading[1], following):
                if following.startswith("Slot "):
                    rows[i + 1] = heading[1] + following[4:]
                continue
            if heading[1] == board_type:
                continue
        data.append(line)
    return data


def _sections(result: DisplayVersionResult, rows: list[str]) -> None:
    section = re.compile(
        rf"(?:{_UPTIME.pattern}|{_POSITION.pattern}"
        r"|(?:BKP|FAN) version information\s*:)"
    )
    for heading, data in blocks(_section_rows(rows), section):
        line = heading[0]
        if uptime := _UPTIME.fullmatch(line):
            board = _slot(result, uptime[1], uptime[3], line)
            board["uptime"] = uptime[5]
            if role := uptime[2] or uptime[4]:
                board["role"] = role
        elif position := _POSITION.fullmatch(line):
            board = _slot(result, position[1], position[2], line)
        else:
            board = Board()
            insert(result.setdefault("boards", {}), line.split()[0], board, line)
        _board(board, data)


@register(OS.HUAWEI_VRP, "display version")
class DisplayVersionParser(
    BaseParser[DisplayVersionResult, "DisplayVersionResultWithNulls"]
):
    """Parse 'display version'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayVersionResult:
        """Read the reported version data."""
        rows = lines(output)
        result = _system(rows)
        sections = []
        for line in rows:
            if re.fullmatch(r"[- ]+", line):
                continue
            text = re.sub(r"^\d+\.\s+", "", " ".join(line.split()))
            if text == f"{result['model']} version information:":
                continue
            sections.append(text)
        _sections(result, sections)
        return result
