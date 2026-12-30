"""Parser for 'dir' command on Arista EOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.dir import DirResultWithNulls

DirectoryPath = Annotated[str, SchemaDoc("Directory path including the filesystem.")]
FileName = Annotated[str, SchemaDoc("File or directory name.")]


class FileEntry(TypedDict):
    """Schema for a single file or directory entry."""

    permissions: str
    size: NotRequired[int]
    date: NotRequired[str]
    type: str


class DirResult(TypedDict):
    """Schema for 'dir' parsed output on Arista EOS."""

    directory: str
    files: dict[FileName, FileEntry]
    subdirectories: NotRequired[dict[DirectoryPath, dict[FileName, FileEntry]]]
    total_bytes: NotRequired[int]
    free_bytes: NotRequired[int]


@register(OS.ARISTA_EOS, "dir")
class DirParser(BaseParser[DirResult, "DirResultWithNulls"]):
    """Parser for 'dir' command on Arista EOS.

    Parses directory listing including file entries with permissions,
    size, date, and name. Extracts total and free space from the
    summary line. Recursive listings also include each subdirectory.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _DIRECTORY_HEADER = re.compile(r"^Directory of (?P<directory>\S+)")
    _LISTING_ENTRY = re.compile(
        r"^\s+(?P<perms>[drwx-]+)\s+(?P<size>\S+)\s+"
        r"(?:<no date>|(?P<date>\S+\s+\S+\s+\S+))\s+(?P<name>.+)$"
    )
    _FILE_ENTRY = re.compile(
        r"^\s+(?P<perms>[drwx-]+)\s+(?P<size>\d+)\s+"
        r"(?P<date>\S+\s+\S+\s+\S+)\s+(?P<name>\S+)$"
    )
    _SPACE_SUMMARY = re.compile(
        r"^(?P<total>\d+)\s+bytes total\s+\((?P<free>\d+)\s+bytes free\)"
    )

    @classmethod
    def _files(cls, rows: list[str]) -> dict[str, FileEntry]:
        """Read a directory, including an explicit empty listing."""
        files: dict[str, FileEntry] = {}
        if rows == ["No files in directory"]:
            return files
        for line in rows:
            match = cls._LISTING_ENTRY.fullmatch(line)
            if not match or match["name"] in files:
                raise ValueError(f"Invalid or repeated file: {line}")
            perms = match["perms"]
            entry = FileEntry(
                permissions=perms,
                type="directory" if perms.startswith("d") else "file",
            )
            if populated(match["size"]):
                if not match["size"].isdecimal():
                    raise ValueError(f"Invalid file size: {line}")
                entry["size"] = int(match["size"])
            if match["date"]:
                entry["date"] = match["date"]
            files[match["name"]] = entry
        return files

    @classmethod
    def _parse_listing(cls, output: str) -> DirResult:
        """Keep the first listing at the root and group subsequent ones by path."""
        lines = cli_lines(output, "dir")
        if not lines:
            raise ValueError("No directory listing")
        summary = lines.pop().strip()
        sections: dict[str, list[str]] = {}
        current: list[str] | None = None
        for line in lines:
            if header := re.fullmatch(r"Directory of (.+)", line.strip()):
                path = header[1]
                if path in sections:
                    raise ValueError(f"Repeated directory: {line}")
                current = []
                sections[path] = current
            elif current is not None:
                current.append(line)
            else:
                raise ValueError(f"Expected directory header: {line}")
        if not sections:
            raise ValueError("No directory header found in output")

        root = next(iter(sections))
        result = DirResult(directory=root, files=cls._files(sections.pop(root)))
        if sections:
            result["subdirectories"] = {
                name: cls._files(rows) for name, rows in sections.items()
            }
        if space := cls._SPACE_SUMMARY.fullmatch(summary):
            result["total_bytes"] = int(space["total"])
            result["free_bytes"] = int(space["free"])
        elif summary != "No space information available":
            raise ValueError(f"Expected space summary: {summary}")
        return result

    @classmethod
    def _parse_file_entry(cls, line: str) -> tuple[str, FileEntry] | None:
        """Parse a single file entry line into a (name, entry) pair."""
        match = cls._FILE_ENTRY.match(line)
        if not match:
            return None
        perms = match.group("perms")
        file_type = "directory" if perms.startswith("d") else "file"
        return (
            match.group("name"),
            FileEntry(
                permissions=perms,
                size=int(match.group("size")),
                date=match.group("date"),
                type=file_type,
            ),
        )

    @classmethod
    def _parse_space_summary(cls, line: str) -> tuple[int, int] | None:
        """Parse the bytes total / bytes free summary line."""
        match = cls._SPACE_SUMMARY.match(line)
        if not match:
            return None
        return int(match.group("total")), int(match.group("free"))

    @classmethod
    def parse(cls, output: str) -> DirResult:
        """Parse 'dir' output on Arista EOS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed directory listing.

        Raises:
            ValueError: If required fields cannot be parsed.
        """
        directory: str | None = None
        files: dict[str, FileEntry] = {}
        total_bytes: int | None = None
        free_bytes: int | None = None

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            if match := cls._DIRECTORY_HEADER.match(stripped):
                if directory is not None:
                    break  # Stop at second directory header (recursive output)
                directory = match.group("directory")
                continue

            if entry := cls._parse_file_entry(line):
                files[entry[0]] = entry[1]
                continue

            if space := cls._parse_space_summary(stripped):
                total_bytes, free_bytes = space

        if directory is None or total_bytes is None or free_bytes is None:
            return cls._parse_listing(output)

        return DirResult(
            directory=directory,
            files=files,
            total_bytes=total_bytes,
            free_bytes=free_bytes,
        )
