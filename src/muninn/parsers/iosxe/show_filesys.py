"""Parse IOS-XE 'show <filesystem> filesys' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_filesys import ShowFilesysResultWithNulls


class ShowFilesysResult(TypedDict):
    """Mount point, filesystem type, and access mode."""

    filesystem: str
    filesystem_path: NotRequired[str]
    filesystem_type: NotRequired[str]
    mounted: str


@register(
    OS.CISCO_IOSXE,
    r"show (?P<filesystem>[^\s|]+) filesys",
    doc_template="show <filesystem> filesys",
)
class ShowFilesysParser(BaseParser[ShowFilesysResult, "ShowFilesysResultWithNulls"]):
    """Read filesystem mount information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFilesysResult:
        """Read filesystem mount information."""
        lines = Lines("\n".join(cli_lines(output)))
        name = lines.expect(r"Filesystem:\s+(\S+)")[1]
        path = lines.value(r"Filesystem Path:\s+(.+)")
        kind = lines.value(r"Filesystem Type:\s+(.+)")
        entry = ShowFilesysResult(
            filesystem=name,
            mounted=lines.expect(r"Mounted:\s+(.+)")[1],
        )
        if path:
            entry["filesystem_path"] = path
        if kind:
            entry["filesystem_type"] = kind
        lines.finish()
        return entry
