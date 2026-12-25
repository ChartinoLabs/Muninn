"""Parser for 'bash df -h' on Arista EOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.parsers.cisco_ftd.show_disk import MountPoint
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.bash_df_h import BashDfHResultWithNulls


class FilesystemEntry(TypedDict):
    """Usage as printed by df, including any scaling suffix."""

    filesystem: str
    size: NotRequired[str]
    used: NotRequired[str]
    available: NotRequired[str]
    use_pct: NotRequired[int]
    mounted_on: str


BashDfHResult = dict[MountPoint, FilesystemEntry]


def _usage(line: str) -> FilesystemEntry:
    try:
        source, size, used, avail, pct, mount = line.split(maxsplit=5)
    except ValueError as exc:
        raise ValueError(f"Invalid filesystem row: {line}") from exc
    entry = FilesystemEntry(filesystem=source, mounted_on=mount)
    if populated(size):
        entry["size"] = size
    if populated(used):
        entry["used"] = used
    if populated(avail):
        entry["available"] = avail
    if populated(pct):
        if not pct.endswith("%") or not pct[:-1].isdecimal():
            raise ValueError(f"Invalid filesystem usage: {line}")
        entry["use_pct"] = int(pct[:-1])
    return entry


@register(OS.ARISTA_EOS, "bash df -h")
class BashDfHParser(BaseParser[BashDfHResult, "BashDfHResultWithNulls"]):
    """Parse EOS filesystem usage by mount point."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> BashDfHResult:
        """Keep wrapped filesystem names and reject malformed or duplicate rows."""
        lines = cli_lines(output, cls.command)
        if (
            not lines
            or " ".join(lines[0].split())
            != "Filesystem Size Used Avail Use% Mounted on"
        ):
            raise ValueError(f"Missing filesystem heading: {lines[:1]}")
        result: BashDfHResult = {}
        for line in unwrap_names(lines[1:]):
            entry = _usage(line)
            mount = entry["mounted_on"]
            if not mount.startswith("/") or mount in result:
                raise ValueError(f"Invalid or duplicate mount point: {line}")
            result[mount] = entry
        if not result:
            raise ValueError("No filesystems found")
        return result
