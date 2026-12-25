"""Parse IOS-XE 'show install version summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation, SchemaDoc
from muninn.tags import ParserTag

from ._fields import is_placeholder
from ._security import report_rows
from .show_install_summary import PackageIdentifier, PackageType

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_install_version_summary import (
        ShowInstallVersionSummaryResultWithNulls,
    )


Version = Annotated[str, SchemaDoc("Installed version string.")]


class VersionEntry(TypedDict):
    """Version properties and package states by type and filename."""

    version_extension: NotRequired[str]
    version_state: NotRequired[str]
    filename: NotRequired[str]
    cw_image: NotRequired[str]
    checksum: NotRequired[str]
    packages: NotRequired[dict[PackageType, dict[PackageIdentifier, str]]]


class ShowInstallVersionSummaryResult(TypedDict):
    """Installed versions at each reported location."""

    locations: dict[NodeLocation, dict[Version, VersionEntry]]


_FIELDS = {
    "Version Extension": "version_extension",
    "Version State": "version_state",
    "Filename": "filename",
    "CW_IMAGE": "cw_image",
    "Checksum": "checksum",
}


def _packages(lines: list[str]) -> dict[str, dict[str, str]]:
    packages: dict[str, dict[str, str]] = {}
    for i in range(0, len(lines), 3):
        rows = lines[i : i + 3]
        match = re.fullmatch(
            r"Package Type:\s*(\S+)\nPackage Name:\s*(.+)\nPackage State:\s*(.+)",
            "\n".join(rows),
        )
        if not match:
            raise ValueError(f"Invalid package: {rows}")
        kind, name, state = match.groups()
        group = packages.setdefault(kind, {})
        if name in group:
            raise ValueError(f"Duplicate package: {rows}")
        group[name] = state
    return packages


def _version(lines: list[str]) -> VersionEntry:
    entry: dict = {}
    for i, line in enumerate(lines):
        if line == "Package List:":
            entry["packages"] = _packages(lines[i + 1 :])
            break
        label, sep, value = line.partition(":")
        key = _FIELDS.get(label)
        if not sep or not key or key in entry:
            raise ValueError(f"Invalid version property: {line}")
        if not is_placeholder(value.strip()):
            entry[key] = value.strip()
    if not entry:
        raise ValueError("Missing version properties")
    return cast(VersionEntry, entry)


@register(OS.CISCO_IOSXE, "show install version all")
@register(
    OS.CISCO_IOSXE,
    r"show install version value (?P<value>[^\s|]+)",
    doc_template="show install version value <value>",
)
@register(OS.CISCO_IOSXE, "show install version summary")
class ShowInstallVersionSummaryParser(
    BaseParser[
        ShowInstallVersionSummaryResult, "ShowInstallVersionSummaryResultWithNulls"
    ]
):
    """Parse 'show install version summary' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowInstallVersionSummaryResult:
        """Group packages under the location and version that precede them."""
        locations: dict[str, dict[str, VersionEntry]] = {}
        versions = None
        rows = report_rows(
            output, r"show install version (?:summary|all|value [^\s|]+)"
        )
        lines = [row.strip() for row in rows]
        i = 0
        while i < len(lines):
            line = lines[i]
            i += 1
            if match := re.fullmatch(r"Location:\s*(\S+)", line):
                if match[1] in locations:
                    raise ValueError(f"Duplicate location: {line}")
                versions = locations[match[1]] = {}
            elif match := re.fullmatch(r"Version:\s*(\S+)", line):
                if versions is None or match[1] in versions:
                    raise ValueError(f"Unexpected version: {line}")
                start = i
                while i < len(lines) and not lines[i].startswith(
                    ("Location:", "Version:")
                ):
                    i += 1
                versions[match[1]] = _version(lines[start:i])
            else:
                raise ValueError(f"Invalid version summary: {line}")
        if not locations or not all(locations.values()):
            raise ValueError("Missing installed versions")
        return ShowInstallVersionSummaryResult(locations=locations)
