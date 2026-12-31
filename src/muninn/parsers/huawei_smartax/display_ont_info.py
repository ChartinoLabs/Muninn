"""Parse Huawei SmartAX display ont info output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    Location,
    OntId,
    blocks,
    cells,
    columns,
    counts,
    insert,
    lines,
    match,
    port,
    present,
    table,
    yes_no,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_info import (
        DisplayOntInfoResultWithNulls,
    )


class Ont(TypedDict, total=False):
    """ONT identity, states and description."""

    sn: str
    control_flag: str
    run_state: str
    config_state: str
    match_state: str
    protect_side: bool
    description: str


class Port(TypedDict):
    """ONT table and printed port totals."""

    onts: dict[OntId, Ont]
    total: NotRequired[int]
    online: NotRequired[int]
    offline: NotRequired[int]


class DisplayOntInfoResult(TypedDict):
    """ONT tables by port."""

    ports: dict[Location, Port]


_HEADING = r"F/S/P\s+ONT\s+SN\s+Control\s+Run\s+Config\s+Match\s+Protect"
_TOTAL = (
    rf"In port ({FSP})\s*, the total (?:number )?of ONTs (?:are|is):\s*"
    r"(\S+), online:\s*([^,\s]+)(?:, offline:\s*(\S+))?"
)
_ROW = rf"({FSP})\s+(\d+)(?:\s+(.+))?"
_KEYS = (
    "sn",
    "control_flag",
    "run_state",
    "config_state",
    "match_state",
    "protect_side",
)


def _unwrap_descriptions(output: str) -> str:
    """Only join text aligned under Description after a full line."""
    rows: list[str] = []
    start = width = 0
    for row in output.splitlines():
        if re.fullmatch(r"\s*-{3,}\s*", row):
            width = len(row.rstrip())
        elif re.fullmatch(r"\s*F/S/P\s+ONT(?:-ID)?\s+Description\s*", row):
            start = row.index("Description")
        elif row.lstrip().startswith("In port "):
            start = 0
        if (
            start
            and width
            and row.strip()
            and len(row) - len(row.lstrip()) == start
            and len(rows[-1].rstrip()) >= width - 1
            and re.fullmatch(_ROW, rows[-1].strip())
        ):
            rows[-1] += row.strip()
        else:
            rows.append(row)
    return "\n".join(rows)


def _descriptions(rows: list[str], location: str, onts: dict[str, Ont]) -> None:
    if not rows:
        return
    headers = (
        ("F/S/P ONT Description", "ID")
        if "ONT-ID" not in rows[0]
        else ("F/S/P ONT-ID Description",)
    )
    seen: set[str] = set()
    for row in table(rows, *headers):
        found = match(_ROW, row)
        key = found[2]
        if port(found[1]) != location or key not in onts or key in seen:
            raise ValueError(f"Unmatched or duplicate description: {row}")
        seen.add(key)
        if found[3] and present(found[3]):
            onts[key]["description"] = found[3]


def _port(heading: str, rows: list[str]) -> tuple[str, Port]:
    data = table(rows, "ID flag state state state side")
    total = match(_TOTAL, data.pop())
    location = port(total[1])
    summary = counts(total[0], total=total[2], online=total[3], offline=total[4])
    entry = cast(Port, dict(summary, onts={}))
    start = next(
        (i for i, row in enumerate(data) if row.startswith("F/S/P")), len(data)
    )
    starts = [
        heading.index(label)
        for label in ("Control", "Run", "Config", "Match", "Protect")
    ]
    for row in data[:start]:
        found = match(_ROW, row)
        if port(found[1]) != location:
            raise ValueError(f"Wrong port in ONT row: {row}")
        if not found[3]:
            raise ValueError(f"Missing ONT status: {row}")
        status = cells(row[found.end(2) :], [0, *(i - found.end(2) for i in starts)])
        values = columns(row, status, _KEYS, protect_side=yes_no)
        insert(entry["onts"], found[2], cast(Ont, values), row)
    if not entry["onts"]:
        raise ValueError(f"Missing ONT rows: {total[0]}")
    _descriptions(data[start:], location, entry["onts"])
    return location, entry


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont info (?P<frame>\d+)",
    doc_template="display ont info <frame>",
)
@register(
    OS.HUAWEI_SMARTAX,
    r"display ont info (?P<frame>\d+) (?P<slot>\d+) (?P<port>\d+)",
    doc_template="display ont info <frame> <slot> <port>",
)
class DisplayOntInfoParser(
    BaseParser[DisplayOntInfoResult, "DisplayOntInfoResultWithNulls"]
):
    """Parse display ont info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntInfoResult:
        """Read the reported ont info data."""
        ports: dict[str, Port] = {}
        for header, rows in blocks(lines(_unwrap_descriptions(output)), _HEADING):
            location, entry = _port(header[0], rows)
            insert(ports, location, entry, rows[-1])
        return {"ports": ports}
