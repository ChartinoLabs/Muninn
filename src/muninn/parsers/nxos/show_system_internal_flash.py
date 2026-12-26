"""Parse NX-OS local and remote mounts."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert
from muninn.parsers.nxos._fields import table_lines
from muninn.parsers.nxos._routing import row_fields
from muninn.parsers.nxos._tables import NUMBER
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_flash import (
        ShowSystemInternalFlashResultWithNulls,
    )


MountPoint = Annotated[str, SchemaDoc("Filesystem mount point.")]


class Mount(TypedDict, total=False):
    """Storage in 1K blocks and utilization as a percentage."""

    blocks_1k: int
    used_1k: int
    available_1k: int
    use_percent: int
    filesystem: str


class ShowSystemInternalFlashResult(TypedDict):
    """Flash usage by mount point."""

    mounts: dict[MountPoint, Mount]


_ROW = re.compile(
    rf"(/\S*)\s+(?P<blocks_1k>{NUMBER})\s+(?P<used_1k>{NUMBER})\s+"
    rf"(?P<available_1k>{NUMBER})\s+(?P<use_percent>{NUMBER})(?:\s+(?P<filesystem>\S+))?"
)


def _mount_row(row: str, ends: tuple[int, ...]) -> str:
    # The four counters are right aligned, even when Filesystem is "none".
    tokens = list(re.finditer(r"\S+", row))
    if len(tokens) >= 6 or len(tokens) < 2:
        return row
    cells = ["-"] * 5
    for token in tokens[1:]:
        if token.end() in ends:
            cells[ends.index(token.end())] = token[0]
        elif token.start() > ends[-1] and cells[-1] == "-":
            cells[-1] = token[0]
        else:
            return row
    return " ".join([tokens[0][0], *cells])


@register(OS.CISCO_NXOS, "show system internal flash")
class ShowSystemInternalFlashParser(
    BaseParser[ShowSystemInternalFlashResult, "ShowSystemInternalFlashResultWithNulls"]
):
    """Parse local and remote mounts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalFlashResult:
        """Parse the CLI output."""
        rows = table_lines(output, "show system internal flash", identifier=r"/\S*")
        header = next(rows, "")
        if (
            " ".join(header.split())
            != "Mount-on 1K-blocks Used Available Use% Filesystem"
        ):
            raise ValueError(f"Invalid mount heading: {header}")
        mounts: dict[str, Mount] = {}
        ends = tuple(m.end() for m in re.finditer(r"\S+", header))[1:5]
        for row in rows:
            if not (m := _ROW.fullmatch(_mount_row(row, ends))):
                raise ValueError(f"Invalid mount: {row}")
            mount = cast(
                Mount,
                row_fields(
                    m, blocks_1k=int, used_1k=int, available_1k=int, use_percent=int
                ),
            )
            insert(mounts, m[1], mount, row)
        if not mounts:
            raise ValueError("No mounts")
        return {"mounts": mounts}
