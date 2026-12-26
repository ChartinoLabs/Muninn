"""Parse IOS-XE 'show version rp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import (
    CELL,
    ReportHeader,
    add,
    blocks,
    cli_lines,
    is_placeholder,
    report_header,
)
from .show_version_mode import PackageLocation

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_version_rp import ShowVersionRpResultWithNulls


PackageName = Annotated[str, SchemaDoc("Package name at this processor or slot.")]


class PackageEntry(TypedDict):
    """Package file and reported build metadata."""

    file: NotRequired[str]
    version: NotRequired[str]
    status: NotRequired[str]
    built: NotRequired[str]
    built_by: NotRequired[str]
    file_sha1_checksum: NotRequired[str]


class ShowVersionRpResult(ReportHeader):
    """Route processor inventory keyed by location and package name."""

    packages: dict[PackageLocation, dict[PackageName, PackageEntry]]


_PACKAGE = re.compile(
    rf"Package: (?P<name>[^,\n]+), version: (?P<version>{CELL}), "
    r"status: (?P<status>.+)\n"
    rf"File: (?P<file>{CELL}), on: (?P<location>\S+)"
    rf"(?:\nBuilt: (?P<built>{CELL}), by: (?P<built_by>{CELL}))?"
    rf"(?:\nFile SHA1 checksum: (?P<file_sha1_checksum>{CELL}))?"
)


@register(
    OS.CISCO_IOSXE,
    r"show version RP (?P<rp>active|standby) (?P<status>installed|running)",
    doc_template="show version RP <rp> <status>",
)
class ShowVersionRpParser(
    BaseParser[ShowVersionRpResult, "ShowVersionRpResultWithNulls"]
):
    """Parser for 'show version rp' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVersionRpResult:
        """Read package records without a role line."""
        lines = cli_lines(output)
        header = report_header(lines)
        packages: dict[str, dict[str, PackageEntry]] = {}
        for package, rows in blocks(lines, r"Package: .+"):
            block = "\n".join([package[0], *rows])
            match = _PACKAGE.fullmatch(block)
            if not match:
                raise ValueError(f"Invalid package record: {block}")
            fields = match.groupdict()
            entries = packages.setdefault(fields.pop("location"), {})
            name = fields.pop("name")
            entry = {k: v for k, v in fields.items() if v and not is_placeholder(v)}
            add(entries, name, cast(PackageEntry, entry), block)
        if not packages:
            raise ValueError("Missing RP package inventory")
        return ShowVersionRpResult(packages=packages, **header)
