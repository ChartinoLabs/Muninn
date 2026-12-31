"""Parse OneAccess OneOS 'ls' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    insert,
    lines,
    present,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.ls import LsResultWithNulls

FileName = Annotated[str, SchemaDoc("File or directory name.")]


class File(TypedDict):
    """File size and long listing columns."""

    size: NotRequired[int]
    permissions: NotRequired[str]
    links: NotRequired[int]
    modified: NotRequired[str]


class LsResult(TypedDict):
    """Directory entries by file name."""

    directory: NotRequired[str]
    files: dict[FileName, File]


@register(OS.ONEACCESS_ONEOS, "ls")
class LsParser(BaseParser[LsResult, "LsResultWithNulls"]):
    """Parse 'ls'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> LsResult:
        """Read directory entries by file name."""
        rows = lines(output, cls.command)
        result = LsResult(files={})
        if heading := re.fullmatch(r"Listing the directory (.+)", rows[0]):
            result["directory"] = heading[1]
            rows.pop(0)
        for row in rows:
            if "directory" in result:
                match = require(rf"(.+?)\s+({COUNT})", row)
                name, size, entry = match[1], match[2], File()
            else:
                match = require(
                    rf"(\S{{10}})\s+(\d+)\s+({COUNT})\s+(\S+\s+\d+\s+\S+)\s+(.+)", row
                )
                name, size = match[5], match[3]
                entry = File(
                    permissions=match[1],
                    links=int(match[2]),
                    modified=match[4],
                )
            if present(size):
                entry["size"] = int(size)
            insert(result["files"], name, entry, row)
        if not rows:
            raise ValueError("Missing directory entries")
        return result
