"""Parse Linux ls -l and ls -al <path> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.ls_long import LsLongResultWithNulls

FileName = Annotated[str, SchemaDoc("File name, excluding the symlink target.")]


class File(TypedDict):
    """Long listing of a file or symbolic link."""

    permissions: str
    links: NotRequired[int]
    owner: str
    group: str
    size: NotRequired[int]
    modified: str
    target: NotRequired[str]


class LsLongResult(TypedDict):
    """Total and file entries in a long directory listing."""

    total: NotRequired[int]
    files: dict[FileName, File]


_COUNT = r"(\d+|(?i:--?|n/a|unknown|none|not set))"
_ROW = re.compile(
    rf"(\S{{10}})\s+{_COUNT}\s+(\S+)\s+(\S+)\s+{_COUNT}\s+"
    r"(\S+\s+\d+\s+(?:\d\d:\d\d|\d{4}))\s+(.+)"
)


def _file(row: str) -> tuple[str, File]:
    if not (m := _ROW.fullmatch(row)):
        raise ValueError(row)
    entry = File(
        permissions=m[1],
        owner=m[3],
        group=m[4],
        modified=" ".join(m[6].split()),
    )
    if populated(m[2]):
        entry["links"] = int(m[2])
    if populated(m[5]):
        entry["size"] = int(m[5])
    name = m[7]
    if m[1].startswith("l"):
        name, _, target = name.partition(" -> ")
        if target:
            entry["target"] = target
    return name, entry


@register(OS.LINUX, "ls -l")
@register(OS.LINUX, r"ls -al (?P<path>[^|\s]+)", doc_template="ls -al <path>")
class LsLongParser(BaseParser[LsLongResult, "LsLongResultWithNulls"]):
    """Parse a long directory listing on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> LsLongResult:
        """Read the CLI output."""
        rows = iter(command_lines(output, re.compile(r"ls (?:-l|-al [^|\s]+)")))
        heading = next(rows, "")
        if not (total := re.fullmatch(rf"total {_COUNT}", heading)):
            raise ValueError(f"Invalid directory total: {heading}")
        files: dict[str, File] = {}
        for row in rows:
            name, entry = _file(row)
            if name in files:
                raise ValueError(row)
            files[name] = entry
        if not files and total[1] != "0":
            raise ValueError("Missing directory entries")
        result = LsLongResult(files=files)
        if populated(total[1]):
            result["total"] = int(total[1])
        return result
