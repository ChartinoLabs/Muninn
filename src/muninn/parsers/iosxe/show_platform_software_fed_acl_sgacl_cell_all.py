"""Parse IOS-XE FED SGACL cell tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_sgacl_cell_all import (
        ShowFedAclSgaclCellAllResultWithNulls,
    )


SourceTag = Annotated[str, SchemaDoc("Source group tag.")]
DestinationTag = Annotated[str, SchemaDoc("Destination group tag.")]


class Cell(TypedDict, total=False):
    """Monitor mode and object identifiers for an SGACL cell."""

    monitor_mode: int
    counter_oid: str
    acl_cg_id: str


class ShowFedAclSgaclCellAllResult(TypedDict):
    """Cells by source and destination group tags."""

    cells: dict[SourceTag, dict[DestinationTag, Cell]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl sgacl cell all",
    doc_template="show platform software fed <mode> acl sgacl cell all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl sgacl cell all",
    doc_template="show platform software fed switch <switch> acl sgacl cell all",
)
class ShowFedAclSgaclCellAllParser(
    BaseParser[ShowFedAclSgaclCellAllResult, "ShowFedAclSgaclCellAllResultWithNulls"]
):
    """Parse FED SGACL cell tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclSgaclCellAllResult:
        """Read FED SGACL cell tables."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(r"SGT\s+DGT\s+Monitor-Mode\s+Counter-OID\s+ACL-CG-ID")
        lines.expect("-+")
        gaps = tuple(
            header[0].index(label) - 1
            for label in ("Monitor-Mode", "Counter-OID", "ACL-CG-ID")
        )
        cells: dict[str, dict[str, Cell]] = {}
        while lines.rows:
            line = lines.rows.popleft()
            pattern = (
                rf"(\d+)\s+(\d+)\s+{NUMBER}\s+{NUMBER}\s+(?:(-?\d+)|{PLACEHOLDER})"
            )
            row = re.fullmatch(pattern, line) or re.fullmatch(
                pattern, sparse_row(line, gaps)
            )
            if not row:
                raise ValueError(f"Invalid row: {line}")
            entry = Cell()
            if row[3]:
                entry["monitor_mode"] = int(row[3])
            if row[4]:
                entry["counter_oid"] = row[4]
            if row[5]:
                entry["acl_cg_id"] = row[5]
            add(cells.setdefault(row[1], {}), row[2], entry, row[0])
        if not cells:
            raise ValueError("Missing SGACL cells")
        return {"cells": cells}
