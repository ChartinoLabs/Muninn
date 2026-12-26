"""Parse Junos 'file list' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._output import (
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.file_list import FileListResultWithNulls


FileName = Annotated[str, SchemaDoc("Symbolic link name.")]


class FileListResult(TypedDict):
    """Listed files and symbolic links with their targets."""

    directory: NotRequired[str]
    files: NotRequired[list[str]]
    symbolic_links: NotRequired[dict[FileName, str]]


@register(
    OS.JUNIPER_JUNOS,
    r"file list (?P<filename>[^\s|]+)",
    doc_template="file list <filename>",
)
@register(OS.JUNIPER_JUNOS, "file list")
class FileListParser(BaseParser[FileListResult, "FileListResultWithNulls"]):
    """Parse a Junos directory or a single file path."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> FileListResult:
        """Keep symbolic link targets separate from ordinary filenames."""
        lines = output_lines(output, r"file list(?: \S+)?")
        result = FileListResult()
        if match := re.fullmatch(r"(/\S*):", lines[0]):
            result["directory"] = match[1]
            lines.pop(0)
        seen: set[str] = set()
        for line in lines:
            row = re.fullmatch(r"(\S+?)(?:@\s+->\s+(\S+))?", line)
            if (
                not row
                or row[1] in seen
                or ("directory" not in result and not line.startswith("/"))
            ):
                raise ValueError(f"Invalid or duplicate file: {line}")
            seen.add(row[1])
            if row[2]:
                result.setdefault("symbolic_links", {})[row[1]] = row[2]
            else:
                result.setdefault("files", []).append(row[1])
        if not seen:
            raise ValueError("No files listed")
        return result
