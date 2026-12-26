"""Parse Cisco ASA ``dir``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.dir import DirResultWithNulls


class FileEntry(TypedDict):
    """Directory entry with its printed timestamp."""

    inode: int
    permissions: str
    size: NotRequired[int]
    date: str


class DirResult(TypedDict):
    """Files and reported disk capacity."""

    directory: str
    files: dict[Annotated[str, SchemaDoc("File or directory name.")], FileEntry]
    file_count: NotRequired[int]
    total_size_bytes: NotRequired[int]
    total_bytes: NotRequired[int]
    free_bytes: NotRequired[int]
    free_pct: NotRequired[int]


_FILE = re.compile(rf"(\d+)\s+(\S+)\s+({NUMBER})\s+(\d+:\d+:\d+ \w+\s+\d+ \d+)\s+(.+)")
_SPACE = re.compile(
    rf"({NUMBER}) bytes total \(({NUMBER}) bytes free(?:/({NUMBER})% free)?\)"
)


@register(OS.CISCO_ASA, "dir")
class DirParser(BaseParser[DirResult, "DirResultWithNulls"]):
    """Parser for Cisco ASA ``dir``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DirResult:
        """Parse ``dir`` CLI output."""
        rows = cli_lines(command_body(output, "dir"))
        if not rows or not (header := re.fullmatch(r"Directory of (\S+)", rows[0])):
            raise ValueError(f"Missing directory: {rows[:1]}")
        if not (space := _SPACE.fullmatch(rows[-1])):
            raise ValueError(f"Invalid disk summary: {rows[-1]}")
        result = DirResult(
            directory=header[1],
            files={},
        )
        cast(dict, result).update(
            counters(("total_bytes", "free_bytes", "free_pct"), *space.groups())
        )
        totals_seen = False
        for line in rows[1:-1]:
            if m := _FILE.fullmatch(line):
                entry = FileEntry(inode=int(m[1]), permissions=m[2], date=m[4])
                if m[3].isdecimal():
                    entry["size"] = int(m[3])
                add(result["files"], m[5], entry, line)
            elif not totals_seen and (
                m := re.fullmatch(
                    rf"({NUMBER}) file\(s\) total size: ({NUMBER}) bytes", line
                )
            ):
                totals_seen = True
                cast(dict, result).update(
                    counters(("file_count", "total_size_bytes"), *m.groups())
                )
            else:
                raise ValueError(f"Invalid directory row: {line}")
        if not result["files"]:
            raise ValueError("No directory entries")
        return result
