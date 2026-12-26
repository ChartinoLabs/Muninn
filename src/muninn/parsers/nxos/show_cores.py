"""Parse 'show cores' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import MISSING, row_fields
from muninn.parsers.nxos._tables import wrapped
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_cores import ShowCoresResultWithNulls


VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]
Instance = Annotated[str, SchemaDoc("Core instance number.")]


class Core(TypedDict, total=False):
    """Process and timestamp for one core."""

    process_name: str
    pid: int
    date: str


class ShowCoresResult(TypedDict):
    """Cores by VDC, module, and instance."""

    vdcs: dict[VdcId, dict[ModuleNumber, dict[Instance, Core]]]


_HEADER = "VDC Module Instance Process-name PID Date(Year-Month-Day Time)"
_ROW = re.compile(
    r"(\d+)\s+(\d+)\s+(\d+)\s+(?P<process_name>(?i:not set)|\S+)\s+"
    rf"(?P<pid>\d+|{MISSING})\s+"
    rf"(?P<date>\d{{4}}-\d{{2}}-\d{{2}}\s+\d{{2}}:\d{{2}}:\d{{2}}|{MISSING})"
)


@register(OS.CISCO_NXOS, "show cores")
class ShowCoresParser(BaseParser[ShowCoresResult, "ShowCoresResultWithNulls"]):
    """Parse 'show cores' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCoresResult:
        """Parse 'show cores' output."""
        rows = list(lines(output, "show cores"))
        if not rows or " ".join(rows[0].split()) != _HEADER:
            raise ValueError(f"Expected core table columns: {rows[:1]}")
        result: ShowCoresResult = {"vdcs": {}}
        starts = tuple(m.start() for m in re.finditer(r"\S+", rows[0]))[:6]
        for line in wrapped(rows[1:], _ROW.pattern):
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            end = starts[4]
            if len(line.split()) == 6 and re.match(r"\S\d+\s", line[end - 1 :]):
                line = line[:end] + " " + line[end:]
            row = aligned(line, starts, r"\d{4}-\d{2}-\d{2}\s+\S+|(?i:not set)|\S+")
            if not (match := _ROW.fullmatch(row)):
                raise ValueError(f"Invalid core row: {line}")
            instances = result["vdcs"].setdefault(match[1], {}).setdefault(match[2], {})
            insert(instances, match[3], cast(Core, row_fields(match, pid=int)), line)
        if not result["vdcs"]:
            raise ValueError("Missing core instances")
        return result
