"""Parse Huawei VRP 'dir' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.dir import DirResultWithNulls

FileName = Annotated[str, SchemaDoc("File or directory name.")]


class FileEntry(TypedDict):
    """A directory row with an optional file size."""

    index: int
    attributes: str
    size_bytes: NotRequired[int]
    date: str
    time: str


class DirResult(TypedDict):
    """Directory entries and reported capacity."""

    directory: str
    files: dict[FileName, FileEntry]
    total_kb: NotRequired[int]
    free_kb: NotRequired[int]


_ROW = re.compile(r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+\s+\d+\s+\d+)\s+(\d+:\d+:\d+)\s+(.+)")
_SPACE = re.compile(r"(\S+) KB total \((\S+) KB free\)")


def _number(value: str, line: str) -> int:
    if not re.fullmatch(r"\d+(?:,\d{3})*", value):
        raise ValueError(f"Invalid size: {line}")
    return int(value.replace(",", ""))


@register(OS.HUAWEI_VRP, "dir")
class DirParser(BaseParser[DirResult, "DirResultWithNulls"]):
    """Parse 'dir'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DirResult:
        """Read the reported dir data."""
        rows = lines(output)
        directory = re.fullmatch(r"Directory of (\S+)", rows[0])
        if (
            not directory
            or len(rows) < 3
            or " ".join(rows[1].split()) != "Idx Attr Size(Byte) Date Time FileName"
        ):
            raise ValueError(f"Invalid directory heading: {rows[:2]}")
        space = _SPACE.fullmatch(rows[-1])
        if not space:
            raise ValueError(f"Invalid directory summary: {rows[-1]}")
        files: dict[str, FileEntry] = {}
        for line in rows[2:-1]:
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid directory row: {line}")
            index, attr, size, date, time, name = match.groups()
            entry = FileEntry(index=int(index), attributes=attr, date=date, time=time)
            if populated(size):
                entry["size_bytes"] = _number(size, line)
            insert(files, name, entry, line)
        result = DirResult(directory=directory[1], files=files)
        if populated(space[1]):
            result["total_kb"] = _number(space[1], rows[-1])
        if populated(space[2]):
            result["free_kb"] = _number(space[2], rows[-1])
        return result
