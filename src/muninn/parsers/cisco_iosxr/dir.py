"""Parser for 'dir' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import check_new, without_prompt
from muninn.parsers.cisco_iosxr._igp_lines import MISSING
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.dir import DirResultWithNulls

FileName = Annotated[str, SchemaDoc("File or directory name.")]


_BYTES_PER_KBYTE = 1024


class FileEntry(TypedDict):
    """Schema for a single file or directory entry."""

    permissions: str
    links: NotRequired[int]
    size_bytes: NotRequired[int]
    date: str
    name: str
    inode: int
    owner: NotRequired[str]
    group: NotRequired[str]
    symlink_target: NotRequired[str]


class DirResult(TypedDict):
    """Schema for 'dir' parsed output."""

    directory: str
    files: dict[FileName, FileEntry]
    total_bytes: NotRequired[int]
    free_bytes: NotRequired[int]


_DIRECTORY_HEADER = re.compile(r"^Directory\s+of\s+(?P<directory>\S+)\s*$")

# IOS-XR dir entry format:
#   74 drwxrwxrwx. 2  4096 Dec  6 19:39 resmon_debug
#   38 -rw-------. 1   444 Nov 15  2023 .bash_history
#   15 lrwxrwxrwx. 1    12 Nov 15 14:58 config -> /misc/config
#
# Fields: inode, permissions (may end with .), links, [owner group], size,
#         month day time_or_year, name [-> target]
_FILE_ENTRY = re.compile(
    r"^\s*(?P<inode>\d+)\s+"
    r"(?P<permissions>[dlrwxsStT-]+\.?)\s+"
    r"(?P<links>\d+)\s+"
    r"(?:(?P<owner>\S+)\s+(?P<group>\S+)\s+)?"
    r"(?P<size>\d+)\s+"
    r"(?P<date>\w{3}\s+\d{1,2}\s+[\d:]+(?:\s+\d{4})?)\s+"
    r"(?P<name>\S+)(?:\s+->\s+(?P<symlink_target>\S+))?\s*$"
)

_BYTE_ENTRY = re.compile(
    r"(?P<inode>\d+)\s+(?P<permissions>[dlrwxsStT-]+\.?)\s+"
    rf"(?P<size>\d+|{MISSING})\s+"
    r"(?P<date>\w{3}\s+\w{3}\s+\d{1,2}\s+[\d:]+\s+\d{4})\s+"
    r"(?P<name>\S+)"
)
_BYTE_SUMMARY = re.compile(
    rf"(?P<total>\d+|{MISSING})\s+bytes\s+total\s+"
    rf"\((?P<free>\d+|{MISSING})\s+bytes\s+free\)"
)
_SUMMARY = re.compile(
    r"^(?P<total>\d+)\s+kbytes\s+total\s+"
    r"\((?P<free>\d+)\s+kbytes\s+free\)\s*$"
)


def _build_file_entry(match: re.Match[str]) -> FileEntry:
    """Build a FileEntry from a regex match."""
    entry = FileEntry(
        permissions=match.group("permissions"),
        links=int(match.group("links")),
        size_bytes=int(match.group("size")),
        date=match.group("date"),
        name=match.group("name"),
        inode=int(match.group("inode")),
    )
    if match.group("owner"):
        entry["owner"] = match.group("owner")
    if match.group("group"):
        entry["group"] = match.group("group")
    if match.group("symlink_target"):
        entry["symlink_target"] = match.group("symlink_target")
    return entry


@register(OS.CISCO_IOSXR, "dir")
@register(OS.CISCO_IOSXR, r"dir (?P<filesystem>\S+)")
class DirParser(BaseParser[DirResult, "DirResultWithNulls"]):
    """Parser for 'dir' command output on IOS-XR.

    Example output:
        Directory of /var/xr/scratch
        74 drwxrwxrwx. 2  4096 Dec  6 19:39 resmon_debug
        22 -rw-rw-rw-. 1  2464 Jan  7 19:34 status_file

        3365348 kbytes total (3163632 kbytes free)
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DirResult:
        """Parse 'dir' output from IOS-XR.

        Args:
            output: Raw CLI output from 'dir' command.

        Returns:
            Parsed directory listing data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        directory = _extract_directory(output)
        summary = _extract_summary(output)
        if summary is None:
            return _byte_listing(output, directory)
        total_bytes, free_bytes = summary
        files = _extract_files(output)

        return DirResult(
            directory=directory,
            files=files,
            total_bytes=total_bytes,
            free_bytes=free_bytes,
        )


def _extract_directory(output: str) -> str:
    """Extract the directory path from the header line."""
    for line in output.splitlines():
        match = _DIRECTORY_HEADER.match(line.strip())
        if match:
            return match.group("directory")
    msg = "No directory header found in output"
    raise ValueError(msg)


def _extract_files(output: str) -> dict[str, FileEntry]:
    """Extract all file entries from the output."""
    files: dict[str, FileEntry] = {}
    for line in output.splitlines():
        match = _FILE_ENTRY.match(line)
        if match:
            entry = _build_file_entry(match)
            files[entry["name"]] = entry
    return files


def _extract_summary(output: str) -> tuple[int, int] | None:
    """Extract total and free space, converting from kbytes to bytes."""
    for line in output.splitlines():
        match = _SUMMARY.match(line.strip())
        if match:
            total_bytes = int(match.group("total")) * _BYTES_PER_KBYTE
            free_bytes = int(match.group("free")) * _BYTES_PER_KBYTE
            return total_bytes, free_bytes
    return None


def _byte_listing(output: str, directory: str) -> DirResult:
    files: dict[str, FileEntry] = {}
    result = DirResult(directory=directory, files=files)
    rows = iter(without_prompt(output).splitlines())
    next(raw for raw in rows if _DIRECTORY_HEADER.match(raw.strip()))
    summary = None
    for line in map(str.strip, rows):
        if not line:
            continue
        if summary:
            raise ValueError(line)
        if summary := _BYTE_SUMMARY.fullmatch(line):
            if summary["total"].isdecimal():
                result["total_bytes"] = int(summary["total"])
            if summary["free"].isdecimal():
                result["free_bytes"] = int(summary["free"])
            continue
        if not (row := _BYTE_ENTRY.fullmatch(line)):
            raise ValueError(line)
        check_new(files, row["name"], line)
        entry = files[row["name"]] = FileEntry(
            name=row["name"],
            inode=int(row["inode"]),
            date=row["date"],
            permissions=row["permissions"],
        )
        if row["size"].isdecimal():
            entry["size_bytes"] = int(row["size"])
    if not summary:
        raise ValueError("No summary line found in output")
    return result
