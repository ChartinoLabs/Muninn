"""Parse OneAccess OneOS 'show soft-file info' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    insert,
    lines,
    present,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_soft_file_info import (
        ShowSoftFileInfoResultWithNulls,
    )

SectionId = Annotated[str, SchemaDoc("Extended flash section number.")]


class Section(TypedDict):
    """Extended flash section."""

    name: str
    size_ko: NotRequired[int]


class ShowSoftFileInfoResult(TypedDict):
    """Software file integrity and extended flash sections."""

    file_name: NotRequired[str]
    file_type: NotRequired[str]
    software_version: NotRequired[str]
    creation_date: NotRequired[str]
    file_size: NotRequired[int]
    file_size_hex: NotRequired[str]
    header_checksum: NotRequired[str]
    computed_checksum: NotRequired[str]
    target_device: NotRequired[str]
    sections: NotRequired[dict[SectionId, Section]]
    status: NotRequired[str]


_BINARY = {
    r"file name\s*=\s*(.+)": ("file_name",),
    r"file type\s*=\s*(.+)": ("file_type",),
    r"software version\s*=\s*(.+)": ("software_version",),
    r"software creation date\s*=\s*(.+)": ("creation_date",),
    r"file size\s*=\s*(\S+) \((\S+)\)": ("file_size", "file_size_hex"),
    r"header checksum\s*=\s*(.+)": ("header_checksum",),
    r"computed checksum\s*=\s*(.+)": ("computed_checksum",),
    r"target device\s*=\s*(.+)": ("target_device",),
    r"[Ff]ile is (.+)": ("status",),
}


@register(OS.ONEACCESS_ONEOS, "show soft-file info")
class ShowSoftFileInfoParser(
    BaseParser[ShowSoftFileInfoResult, "ShowSoftFileInfoResultWithNulls"]
):
    """Parse 'show soft-file info'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSoftFileInfoResult:
        """Read software file integrity and extended flash sections."""
        rows = lines(output, cls.command)
        require(r"Binary file informations? :", rows.pop(0))
        result: dict = {}
        for row in rows:
            if re.fullmatch("-+ Extended Flash Binary -+", row):
                insert(result, "sections", {}, row)
            elif "sections" in result and row.startswith("---"):
                m = require(rf"-+ Section (\d+) : (.+) / ({COUNT}) ko", row)
                section = Section(name=m[2])
                if present(m[3]):
                    section["size_ko"] = int(m[3])
                insert(result["sections"], m[1], section, row)
            else:
                read_fields(result, row, _BINARY, {"file_size": int})
        if not result:
            raise ValueError("Missing binary file information")
        return cast(ShowSoftFileInfoResult, result)
