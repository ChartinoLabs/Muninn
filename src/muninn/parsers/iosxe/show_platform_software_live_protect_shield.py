"""Parse IOS-XE Live Protect shield modes and hit counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._gdoi import number, present
from ._security import Lines, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_live_protect_shield import (
        ShowPlatformSoftwareLiveProtectShieldResultWithNulls,
    )

ShieldId = Annotated[str, SchemaDoc("Live Protect shield ID.")]


class Shield(TypedDict, total=False):
    """Current mode and hit counters for one shield."""

    mode: str
    enforcing_hits: int
    monitoring_hits: int
    total_hits: int


class ShowPlatformSoftwareLiveProtectShieldResult(TypedDict):
    """Live Protect shields keyed by the printed LP Shield ID."""

    shields: dict[ShieldId, Shield]


def _shield_row(lines: Lines, columns: str) -> tuple[str, list[str]]:
    """Keep the hit columns aligned when a shield ID reaches the mode column."""
    start = columns.index("Mode")
    row = lines.expect(r"\s*(\S+)(.*)")
    line = row[0]
    if row.start(1) >= start:
        raise ValueError(f"Missing shield ID: {line}")
    end = row.end(1)
    if end >= start:
        version = re.match(r"\s*\S+-v\d+", line, re.I)
        if not row[2] and lines.next_line.startswith(" " * start):
            line += " " + lines.rows.popleft()[start:]
        elif version and start <= version.end() < end:
            # The version suffix touches the mode.
            end = version.end()
            line = line[:end] + " " + line[end:]
        columns = columns[:start].ljust(end + 1) + columns[start:]
    return line, table_fields(line, columns)


@register(OS.CISCO_IOSXE, "show platform software live-protect shield")
class ShowPlatformSoftwareLiveProtectShieldParser(
    BaseParser[
        ShowPlatformSoftwareLiveProtectShieldResult,
        "ShowPlatformSoftwareLiveProtectShieldResultWithNulls",
    ]
):
    """Parse the IOS-XE Live Protect shield table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareLiveProtectShieldResult:
        """Read each hit count independently, including the printed total."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        header = lines.expect(
            r"\s*LP Shield ID\s+Mode\s+Enforcing Hits\s+Monitoring Hits\s+Total Hits"
        )[0]
        lines.expect(r"\s*-{3,}")
        columns = header.replace("LP Shield ID", "LP_Shield_ID").replace(
            " Hits", "_Hits"
        )
        shields: dict[str, Shield] = {}
        while lines.rows:
            line, (key, mode, enforcing, monitoring, total) = _shield_row(
                lines, columns
            )
            if not present(key) or not any((enforcing, monitoring, total)):
                raise ValueError(f"Invalid shield row: {line}")
            entry = Shield()
            if present(mode):
                entry["mode"] = mode
            if present(enforcing):
                entry["enforcing_hits"] = number(enforcing, line)
            if present(monitoring):
                entry["monitoring_hits"] = number(monitoring, line)
            if present(total):
                entry["total_hits"] = number(total, line)
            add(shields, key, entry, line)
        if not shields:
            raise ValueError("Missing Live Protect shield rows")
        return {"shields": shields}
