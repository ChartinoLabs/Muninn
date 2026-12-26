"""Parse Junos 'file list <path> detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    insert,
    match_row,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.file_list_detail import (
        FileListDetailResultWithNulls,
    )


FilePath = Annotated[str, SchemaDoc("File path or unmatched path pattern.")]


class FileEntry(TypedDict):
    """Attributes from a long file listing."""

    permissions: str
    links: NotRequired[int]
    owner: str
    group: str
    size: NotRequired[int]
    modified: str


class FileListDetailResult(TypedDict):
    """Files by path with the reported total and any lookup errors."""

    files: dict[FilePath, FileEntry]
    errors: NotRequired[dict[FilePath, str]]
    total_files: NotRequired[int]


_FILE = re.compile(
    rf"(\S{{10}})\s+({NUMBER})\s+(\S+)\s+(\S+)\s+({NUMBER})\s+"
    r"(\w{3}\s+\d+\s+(?:\d{4}|\d+:\d\d))\s+(/.+)"
)


@register(OS.JUNIPER_JUNOS, "show system core-dumps no-forwarding")
@register(OS.JUNIPER_JUNOS, "show system core-dumps")
@register(
    OS.JUNIPER_JUNOS,
    r"file list (?P<path>[^\s|]+) detail",
    doc_template="file list <path> detail",
)
class FileListDetailParser(
    BaseParser[FileListDetailResult, "FileListDetailResultWithNulls"]
):
    """Read detailed file listings and system core dumps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> FileListDetailResult:
        """Keep unmatched file patterns alongside successful matches."""
        lines = output_lines(
            output, r"file list \S+ detail|show system core-dumps(?: no-forwarding)?"
        )
        total = match_row(re.compile(rf"total files:\s+({NUMBER})"), lines.pop())
        result = FileListDetailResult(files={})
        if populated(total[1]):
            result["total_files"] = int(total[1])
        for line in lines:
            if error := re.fullmatch(r"(/\S+):\s+(No such file or directory)", line):
                insert(result.setdefault("errors", {}), error[1], error[2], line)
            else:
                row = match_row(_FILE, line)
                entry = FileEntry(
                    permissions=row[1],
                    owner=row[3],
                    group=row[4],
                    modified=row[6],
                )
                if populated(row[2]):
                    entry["links"] = int(row[2])
                if populated(row[5]):
                    entry["size"] = int(row[5])
                insert(result["files"], row[7], entry, line)
        if not result["files"] and result.get("total_files") != 0:
            raise ValueError("Missing file entries")
        return result
