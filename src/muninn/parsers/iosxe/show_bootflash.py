"""Parse IOS-XE 'show bootflash:' and 'show usb0:' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bootflash import ShowBootflashResultWithNulls


PathName = Annotated[str, SchemaDoc("Full file or directory path.")]


class FileEntry(TypedDict):
    """One file or directory in the listing."""

    index: int
    length: NotRequired[int]
    date: str


class ShowBootflashResult(TypedDict):
    """Directory listing and reported space usage."""

    files: dict[PathName, FileEntry]
    available_bytes: NotRequired[int]
    used_bytes: NotRequired[int]


@register(OS.CISCO_IOSXE, "show usb0:")
@register(OS.CISCO_IOSXE, "show bootflash:")
class ShowBootflashParser(
    BaseParser[ShowBootflashResult, "ShowBootflashResultWithNulls"]
):
    """Read file paths and capacity."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowBootflashResult:
        """Preserve path spaces and fractional seconds."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"(?:Bootflash:\s+)?-#-\s+-+length-+\s+-+date/time-+\s+path")
        files: dict[str, FileEntry] = {}
        while row := lines.take(
            rf"(\d+)\s+(?:{NUMBER}\s+)?"
            r"(\w+\s+\d+\s+\d{4}\s+[\d:]+(?:\.\d+)?\s+[+-][\d:]+)\s+(/.+)"
        ):
            entry = FileEntry(index=int(row[1]), date=row[3])
            if row[2]:
                entry["length"] = int(row[2])
            add(files, row[4], entry, row[0])
        usage = lines.expect(rf"{NUMBER} bytes available \({NUMBER} bytes used\)")
        lines.finish()
        result = ShowBootflashResult(files=files)
        if usage[1]:
            result["available_bytes"] = int(usage[1])
        if usage[2]:
            result["used_bytes"] = int(usage[2])
        return result
