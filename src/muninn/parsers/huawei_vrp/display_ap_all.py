"""Parse Huawei VRP 'display ap all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import columns, count, insert, lines, totals
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_ap_all import DisplayApAllResultWithNulls


ApId = Annotated[str, SchemaDoc("Access point ID.")]
StateCode = Annotated[str, SchemaDoc("AP state code in the summary.")]


class AccessPoint(TypedDict, total=False):
    """AP identification, state and associated station count."""

    mac: str
    name: str
    group: str
    ip: str
    type: str
    state: str
    sta: int
    uptime: str
    extra_info: str
    scene: str


class State(TypedDict):
    """State description and number of access points."""

    description: str
    count: NotRequired[int]


class DisplayApAllResult(TypedDict):
    """Access points by ID and counts by state."""

    states: dict[StateCode, State]
    aps: dict[ApId, AccessPoint]
    total: NotRequired[int]


_HEADER = "ID MAC Name Group IP Type State STA Uptime ExtraInfo Scene"
_KEYS = (
    "mac",
    "name",
    "group",
    "ip",
    "type",
    "state",
    "sta",
    "uptime",
    "extra_info",
    "scene",
)


def _ap(result: DisplayApAllResult, heading: str, row: str) -> None:
    # AP names may contain spaces. A state wider than its column can
    # shift the station count and every column to its right.
    identifier, *values = columns(row, heading)
    # If a name overflows its column, locate the group and following
    # values from the right. Leave ordinary blank cells in place.
    if " " in values[2] or " " in values[4] or " " in values[5]:
        parts = row[heading.index("Name") :].rsplit(None, 8)
        if len(parts) != 9:
            raise ValueError(f"Invalid AP columns: {row}")
        values[1:] = parts
    tail = row[heading.index("State") :].split()
    if len(tail) in (4, 5) and len(tail[0]) >= heading.index("STA") - heading.index(
        "State"
    ):
        values[5:] = [*tail, *([""] if len(tail) == 4 else [])]
    if not identifier.isdecimal() or not values[0] or not any(values[1:]):
        raise ValueError(f"Invalid AP row: {row}")
    data: dict[str, str | int] = {}
    for key, value in zip(_KEYS, values, strict=True):
        if not populated(value):
            continue
        if key == "sta":
            if not value.isdecimal():
                raise ValueError(f"Invalid station count: {row}")
            data[key] = int(value)
        else:
            data[key] = value
    insert(result["aps"], identifier, cast(AccessPoint, data), row)


@register(OS.HUAWEI_VRP, "display ap all")
class DisplayApAllParser(BaseParser[DisplayApAllResult, "DisplayApAllResultWithNulls"]):
    """Parse 'display ap all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> DisplayApAllResult:
        """Parse the output of 'display ap all'."""
        rows = lines(output)
        if rows[0] != "Total AP information:":
            raise ValueError(f"Missing AP overview: {rows[0]}")
        result = cast(DisplayApAllResult, totals(rows[-1], ("Total",)))
        result["states"] = {}
        result["aps"] = {}
        heading = ""
        for row in rows[1:-1]:
            if heading:
                _ap(result, heading, row)
            elif " ".join(row.split()) == _HEADER:
                heading = row
            elif match := re.fullmatch(r"(\S+)\s*:\s*(.+?)\s+\[(\S+)\]", row):
                state = State(description=match[2])
                if (number := count(match[3], row)) is not None:
                    state["count"] = number
                insert(result["states"], match[1], state, row)
            elif not re.fullmatch(
                r"(?:ExtraInfo\s*:\s*Extra information|"
                r"P\s*:\s*insufficient power supply)",
                row,
            ):
                raise ValueError(f"Invalid AP overview: {row}")
        if not heading:
            raise ValueError(f"Missing AP table: {rows[-1]}")
        return result
