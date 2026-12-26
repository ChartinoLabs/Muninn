"""Parse 'show vdc resource detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import counts, insert, named_rows
from ._fields import counter_cells
from ._tables import blocks, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vdc_resource_detail import (
        ShowVdcResourceDetailResultWithNulls,
    )


ResourceName = Annotated[str, SchemaDoc("VDC resource name.")]
VdcName = Annotated[str, SchemaDoc("Virtual device context name.")]


class Allocation(TypedDict, total=False):
    """Resource limits and usage for one VDC."""

    min: int
    max: int
    used: int
    unused: int
    avail: int


class Resource(TypedDict):
    """Global resource totals and per-VDC allocations."""

    used: NotRequired[int]
    unused: NotRequired[int]
    free: NotRequired[int]
    avail: NotRequired[int]
    total: NotRequired[int]
    vdcs: dict[VdcName, Allocation]


class ShowVdcResourceDetailResult(TypedDict):
    """Resources keyed by their CLI names."""

    resources: dict[ResourceName, Resource]


_HEADER = (
    r"\s*(\S+)\s+(\S+) used\s+(\S+) unused\s+(\S+) free\s+(\S+) avail\s+(\S+) total"
)
_TOTALS = ("used", "unused", "free", "avail", "total")
_LIMITS = ("min", "max", "used", "unused", "avail")


def _resource(header: re.Match[str], rows: list[str]) -> Resource:
    totals = counts(_TOTALS, list(header.groups()[1:]), header[0])
    table = [row for row in rows if not SEPARATOR_DASH_SPACE_RE.fullmatch(row)]
    if not table or " ".join(table[0].split()) != "Vdc Min Max Used Unused Avail":
        raise ValueError(f"Invalid VDC table: {table[:1]}")
    vdcs: dict[str, Allocation] = {}
    positions = tuple(m.start() for m in re.finditer(r"\S+", table[0].strip()))[1:]
    for name, row, skip in named_rows(table[1:], positions[0], positions[1]):
        cells = counter_cells(row, positions, skip)
        insert(vdcs, name, cast(Allocation, counts(_LIMITS, cells, row)), row)
    return {"vdcs": vdcs, **totals}


@register(
    OS.CISCO_NXOS,
    r"show vdc resource(?: (?P<resource>[^\s|]+))? detail",
    doc_template="show vdc resource [<resource>] detail",
)
class ShowVdcResourceDetailParser(
    BaseParser[ShowVdcResourceDetailResult, "ShowVdcResourceDetailResultWithNulls"]
):
    """Parse 'show vdc resource detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVdcResourceDetailResult:
        """Parse the CLI output."""
        resources: dict[str, Resource] = {}
        for header, rows in blocks(raw_lines(output), _HEADER):
            insert(resources, header[1], _resource(header, rows), header[0])
        return {"resources": resources}
