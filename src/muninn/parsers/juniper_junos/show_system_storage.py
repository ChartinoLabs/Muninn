"""Parse Junos 'show system storage' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.juniper_junos._output import (
    PLACEHOLDER,
    insert,
    match_usage_row,
    output_lines,
    table_rows,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_storage import (
        ShowSystemStorageResultWithNulls,
    )


MountPoint = Annotated[str, SchemaDoc("Path where the filesystem is mounted.")]


class FileSystem(TypedDict):
    """Storage usage with the CLI size suffixes."""

    filesystem: str
    size: NotRequired[str]
    used: NotRequired[str]
    available: NotRequired[str]
    capacity_percent: NotRequired[int]


class ShowSystemStorageResult(TypedDict):
    """Filesystems indexed by mount point."""

    mounts: dict[MountPoint, FileSystem]


_SIZE = rf"(\d+(?:\.\d+)?[A-Za-z]*|{PLACEHOLDER})"
_ROW = re.compile(
    rf"(\S+)\s+{_SIZE}\s+{_SIZE}\s+{_SIZE}\s+(\d+%|{PLACEHOLDER}%?)\s+(/.*)"
)


@register(OS.JUNIPER_JUNOS, "show system storage no-forwarding")
@register(OS.JUNIPER_JUNOS, "show system storage")
class ShowSystemStorageParser(
    BaseParser[ShowSystemStorageResult, "ShowSystemStorageResultWithNulls"]
):
    """Parse storage usage by mount point."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemStorageResult:
        """Use the mount path to distinguish multiple tmpfs rows."""
        lines = output_lines(
            output, r"show system storage(?: no-forwarding| \| no-more)?", indent=True
        )
        mounts: dict[str, FileSystem] = {}
        for line in unwrap_names(
            table_rows(lines, "Filesystem Size Used Avail Capacity Mounted on")
        ):
            line = line.strip()
            row = match_usage_row(_ROW, line, lines[0].strip(), 4)
            entry = FileSystem(filesystem=row[1])
            if populated(row[2]):
                entry["size"] = row[2]
            if populated(row[3]):
                entry["used"] = row[3]
            if populated(row[4]):
                entry["available"] = row[4]
            if populated(capacity := row[5].removesuffix("%")):
                entry["capacity_percent"] = int(capacity)
            insert(mounts, row[6], entry, line)
        return {"mounts": mounts}
