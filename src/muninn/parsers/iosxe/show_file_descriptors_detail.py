"""Parse IOS-XE 'show file descriptors detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import is_placeholder, sparse_row, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_file_descriptors_detail import (
        ShowFileDescriptorsDetailResultWithNulls,
    )


Descriptor = Annotated[str, SchemaDoc("File descriptor number.")]


class FileDescriptor(TypedDict):
    """Open file information and optional diagnostic details."""

    position: NotRequired[int]
    open: NotRequired[
        Annotated[str, SchemaDoc("Open flags as printed, including leading zeros.")]
    ]
    pid: NotRequired[int]
    path: NotRequired[str]
    filename: NotRequired[str]
    traceback: NotRequired[str]


class ShowFileDescriptorsDetailResult(TypedDict):
    """Open files by descriptor number."""

    file_descriptors: dict[Descriptor, FileDescriptor]


_ROW = re.compile(r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.+))?")


def _entry(match: re.Match[str]) -> FileDescriptor:
    _, position, flags, pid, path = match.groups()
    entry = FileDescriptor()
    if any(not (v.isdecimal() or is_placeholder(v)) for v in (position, pid)):
        raise ValueError(f"Invalid file row: {match[0]}")
    if not is_placeholder(position):
        entry["position"] = int(position)
    if not is_placeholder(flags):
        entry["open"] = flags
    if not is_placeholder(pid):
        entry["pid"] = int(pid)
    if path and not is_placeholder(path):
        entry["path"] = path
    return entry


def _detail(line: str, fd: str, entry: FileDescriptor) -> None:
    if match := re.fullmatch(r"Filename:\s+(.+?)\s+Fd:\s+(\d+)", line):
        if match[2] != fd or "filename" in entry:
            raise ValueError(f"Unexpected descriptor: {line}")
        if not is_placeholder(match[1]):
            entry["filename"] = match[1]
    elif line.startswith("-Traceback= ") and "traceback" not in entry:
        value = line.split("=", 1)[1].strip()
        if not is_placeholder(value):
            entry["traceback"] = value
    else:
        raise ValueError(f"Invalid file detail: {line}")


@register(OS.CISCO_IOSXE, "show file descriptors detail")
class ShowFileDescriptorsDetailParser(
    BaseParser[
        ShowFileDescriptorsDetailResult, "ShowFileDescriptorsDetailResultWithNulls"
    ]
):
    """Parse 'show file descriptors detail' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFileDescriptorsDetailResult:
        """Attach each filename and traceback to its descriptor row."""
        entries: dict[str, FileDescriptor] = {}
        fd = None
        for raw in system_lines(output, cls.command, aligned=True):
            line = raw.strip()
            if line == "File Descriptors:" or line.split() == [
                "FD",
                "Position",
                "Open",
                "PID",
                "Path",
            ]:
                continue
            if match := _ROW.fullmatch(sparse_row(raw, (6, 16, 22, 27)).strip()):
                fd = match[1]
                if fd in entries:
                    raise ValueError(f"Duplicate file descriptor: {line}")
                entries[fd] = _entry(match)
            elif fd is not None:
                _detail(line, fd, entries[fd])
            else:
                raise ValueError(f"Invalid file row: {line}")
        if not entries:
            raise ValueError("Missing file descriptors")
        return ShowFileDescriptorsDetailResult(file_descriptors=entries)
