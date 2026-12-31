"""Parse Huawei SmartAX display version output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    blocks,
    fields,
    insert,
    lines,
    match,
    present,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_version import (
        DisplayVersionResultWithNulls,
    )

Role = Annotated[str, SchemaDoc("Mainboard role.")]
Area = Annotated[str, SchemaDoc("Program or data area letter.")]


class Mainboard(TypedDict, total=False):
    """Current areas and versions of both banks."""

    current_program_area: str
    current_data_area: str
    program_versions: dict[Area, str]
    data_versions: dict[Area, str]


class DisplayVersionResult(TypedDict):
    """System software, mainboard areas and uptime."""

    version: str
    patch: NotRequired[str]
    product: str
    mainboards: NotRequired[dict[Role, Mainboard]]
    uptime: NotRequired[str]


_BOARD = r"(\S+) Mainboard Running Area Information:"


def _mainboard(rows: list[str]) -> Mainboard:
    board = Mainboard()
    seen: set[str] = set()
    for row in rows:
        label = row.partition(":")[0].strip()
        if label in seen:
            raise ValueError(f"Duplicate mainboard field: {row}")
        seen.add(label)
        if current := re.fullmatch(r"Current (Program|Data) Area\s*:\s*(.+)", row):
            if present(current[2]):
                insert(
                    cast(dict, board),
                    f"current_{current[1].lower()}_area",
                    current[2],
                    row,
                )
        else:
            version = match(r"(Program|Data) Area (\S+) Version\s*:\s*(\S+)", row)
            if present(version[3]):
                target = (
                    board.setdefault("data_versions", {})
                    if version[1] == "Data"
                    else board.setdefault("program_versions", {})
                )
                insert(target, version[2], version[3], row)
    if not board:
        raise ValueError("Missing running area information")
    return board


@register(OS.HUAWEI_SMARTAX, "display version")
class DisplayVersionParser(
    BaseParser[DisplayVersionResult, "DisplayVersionResultWithNulls"]
):
    """Parse display version."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayVersionResult:
        """Read the reported version data."""
        rows = lines(output)
        uptime = ""
        for i, row in enumerate(rows):
            if row.startswith("Uptime is "):
                if i + 1 < len(rows):
                    raise ValueError(f"Unexpected data after uptime: {rows[i + 1]}")
                uptime = match(r"Uptime is (.+)", rows.pop())[1]
                break
        start = next(
            (i for i, row in enumerate(rows) if re.fullmatch(_BOARD, row)), len(rows)
        )
        data = fields(
            rows[:start], {"VERSION": "version", "PATCH": "patch", "PRODUCT": "product"}
        )
        if not {"version", "product"} <= data.keys():
            raise ValueError(f"Missing software information: {rows[:start]}")
        if present(uptime):
            data["uptime"] = uptime
        if start == len(rows):
            return cast(DisplayVersionResult, data)
        boards: dict[str, Mainboard] = {}
        for header, body in blocks(rows[start:], _BOARD):
            insert(boards, header[1], _mainboard(body), header[0])
        return cast(DisplayVersionResult, dict(data, mainboards=boards))
