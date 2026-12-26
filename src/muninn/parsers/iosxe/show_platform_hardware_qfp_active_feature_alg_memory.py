"""Parse IOS-XE ALG memory pools and tables."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, cli_lines, sparse_row
from ._qfp_alg import Resource
from ._qfp_datapath import count_fields
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_memory import (  # noqa: E501
        ShowQfpAlgMemoryResultWithNulls,
    )


class Pool(TypedDict, total=False):
    """Pool entries, limit, size, and additions."""

    num_entries: int
    entry_limit: int
    size_bytes: int
    num_additions: int


class Table(TypedDict, total=False):
    """Table entry count and size."""

    num_entries: int
    size_bytes: int


class ShowQfpAlgMemoryResult(TypedDict):
    """ALG memory resources."""

    pools: dict[Resource, Pool]
    tables: dict[Resource, Table]


def pool_row(lines: Lines, heading: str) -> re.Match[str]:
    """Read a named pool and its aligned counters, including blank cells."""
    gaps = tuple(m.start() - 1 for m in re.finditer(r"\S+", heading))[1:]
    pattern = r"(.+?)" + rf"\s+{NUMBER}" * len(gaps)
    line = lines.rows.popleft() if lines.rows else ""
    if row := re.fullmatch(pattern, sparse_row(line, gaps)):
        return row
    if len(line) >= gaps[0] and re.fullmatch(
        NUMBER + rf"\s+{NUMBER}" * (len(gaps) - 1), lines.next_line
    ):
        if row := re.fullmatch(pattern, line + " " + lines.next_line):
            lines.rows.popleft()
            return row
    # A full name can touch the first counter without a separator.
    start = gaps[0] + 1
    if line[start : start + 1].isdigit() and not line[start - 1].isspace():
        if row := re.fullmatch(pattern, line[:start] + " " + line[start:]):
            return row
    raise ValueError(f"Invalid pool row: {line}")


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature alg memory")
class ShowQfpAlgMemoryParser(
    BaseParser[ShowQfpAlgMemoryResult, "ShowQfpAlgMemoryResultWithNulls"]
):
    """Parse ALG memory pools and tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpAlgMemoryResult:
        """Read ALG memory pools and tables."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Pool information:")
        heading = lines.expect(
            r"Pool-Name\s+Num-Entries\s+Entry-Limit\s+Size\(bytes\)\s+Num-Additions"
        )
        lines.expect("-+")
        result = ShowQfpAlgMemoryResult(pools={}, tables={})
        while not lines.take("Table information:"):
            row = pool_row(lines, heading[0])
            pool = cast(
                Pool,
                count_fields(
                    row.groups()[1:],
                    "num_entries",
                    "entry_limit",
                    "size_bytes",
                    "num_additions",
                ),
            )
            add(result["pools"], row[1], pool, row[0])
        while lines.rows:
            row = lines.expect(
                rf"(.+?):\s*Num-Entries:\s*{NUMBER},\s*Size\(bytes\):\s*{NUMBER}"
            )
            table = cast(
                Table, count_fields(row.groups()[1:], "num_entries", "size_bytes")
            )
            add(result["tables"], row[1], table, row[0])
        if not result["pools"] and not result["tables"]:
            raise ValueError("Missing ALG memory rows")
        return result
