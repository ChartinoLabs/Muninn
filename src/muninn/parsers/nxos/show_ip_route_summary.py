"""Parse NX-OS 'show ip route summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._tables import NUMBER, blocks, insert, present, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_route_summary import (
        ShowIpRouteSummaryResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Protocol name including any process suffix.")]
MaskLength = Annotated[str, SchemaDoc("Prefix length including the slash.")]


class RouteSummary(TypedDict):
    """Route totals and path counts in one VRF."""

    total_routes: int
    total_paths: int
    best_paths: dict[Protocol, int]
    backup_paths: dict[Protocol, int]
    routes_per_mask_length: NotRequired[dict[MaskLength, int]]


class ShowIpRouteSummaryResult(TypedDict):
    """IPv4 routing summaries by VRF."""

    vrfs: dict[VrfName, RouteSummary]


def _protocols(result: RouteSummary, row: str, backup_column: int) -> None:
    """A lone count may be in either column."""
    line = " ".join(row.split())
    backup_only = len(row) - len(row.lstrip()) >= backup_column
    if line == "None":
        return
    match = re.fullmatch(
        rf"(\S+) *: *({NUMBER})(?: (?:None|(\S+) *: *({NUMBER})))?", line
    )
    if not match or (backup_only and match[3]):
        raise ValueError(f"Invalid protocol counts: {line}")
    if present(match[2]):
        table = result["backup_paths"] if backup_only else result["best_paths"]
        insert(table, match[1], int(match[2]))
    if match[3] and present(match[4]):
        insert(result["backup_paths"], match[3], int(match[4]))


def _summary(rows: list[str]) -> RouteSummary:
    heading = " ".join(" ".join(rows[:3]).split())
    match = re.fullmatch(
        r"Total number of routes: (\d+) Total number of paths: (\d+) "
        r"Best paths per protocol: Backup paths per protocol:",
        heading,
    )
    if not match:
        raise ValueError(f"Invalid route summary heading: {heading}")
    result = RouteSummary(
        total_routes=int(match[1]),
        total_paths=int(match[2]),
        best_paths={},
        backup_paths={},
    )
    backup_column = rows[2].index("Backup")
    for row in rows[3:]:
        line = " ".join(row.split())
        if line == "Number of routes per mask-length:":
            if "routes_per_mask_length" in result:
                raise ValueError(f"Duplicate section: {line}")
            result["routes_per_mask_length"] = {}
        elif "routes_per_mask_length" in result:
            if not re.fullmatch(r"/\d+ *: *\d+(?: /\d+ *: *\d+)*", line):
                raise ValueError(f"Invalid mask counts: {line}")
            for mask, count in re.findall(r"(/\d+) *: *(\d+)", line):
                insert(result["routes_per_mask_length"], mask, int(count))
        else:
            _protocols(result, row, backup_column)
    return result


@register(
    OS.CISCO_NXOS,
    r"show ip route summary(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip route summary [vrf <vrf>]",
)
class ShowIpRouteSummaryParser(
    BaseParser[ShowIpRouteSummaryResult, "ShowIpRouteSummaryResultWithNulls"]
):
    """Parse show ip route summary on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteSummaryResult:
        """Parse the CLI output."""
        vrfs: dict[str, RouteSummary] = {}
        for header, rows in blocks(
            raw_lines(output), r'\s*IP Route Table for VRF "([^"]+)"'
        ):
            insert(vrfs, header[1], _summary(rows))
        return {"vrfs": vrfs}
