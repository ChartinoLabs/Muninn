"""Parse IOS-XE show install package output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_install_package import (
        ShowInstallPackageResultWithNulls,
    )


class InternalPackage(TypedDict):
    """Build and target information from the package header."""

    name: str
    build_time: str
    release_date: str
    route_processor: str
    platform: str
    user: str
    package_name: str
    build: str
    boot_architecture: NotRequired[str]
    card_types: NotRequired[str]


class PackageFile(TypedDict, total=False):
    """Contents of the package file."""

    package: str
    size: int
    raw_disk_file_sha1sum: str
    header_size_bytes: int
    package_type: int
    package_flags: int
    header_version: int
    internal_package_information: InternalPackage
    bootable: bool
    timestamp: str


class ShowInstallPackageResult(TypedDict):
    """Installation package and SMU metadata."""

    name: str
    version: str
    platform: str
    package_type: str
    defect_id: NotRequired[str]
    package_state: str
    supersedes_list: NotRequired[list[str]]
    smu_fixes_list: NotRequired[list[str]]
    smu_id: NotRequired[str]
    smu_type: NotRequired[str]
    smu_compatible_with_version: NotRequired[str]
    smu_impact: NotRequired[str]
    package_file: NotRequired[PackageFile]


def _internal(lines: Lines) -> InternalPackage:
    lines.expect("Internal package information:")
    name = lines.expect("Name: (.+)")[1]
    build_time = lines.expect("BuildTime: (.+)")[1]
    release_date = lines.expect("ReleaseDate: (.+)")[1]
    architecture = lines.value(r"BootArchitecture:\s*(.*)")
    info = InternalPackage(
        name=name,
        build_time=build_time,
        release_date=release_date,
        route_processor=lines.expect("RouteProcessor: (.+)")[1],
        platform=lines.expect("Platform: (.+)")[1],
        user=lines.expect("User: (.+)")[1],
        package_name=lines.expect("PackageName: (.+)")[1],
        build=lines.expect("Build: (.+)")[1],
    )
    if architecture:
        info["boot_architecture"] = architecture
    if cards := lines.value(r"CardTypes:\s*(.*)"):
        info["card_types"] = cards
    return info


def _file(lines: Lines) -> PackageFile:
    fields: dict[str, object] = {"package": lines.expect("Package: (.+)")[1]}
    if (size := lines.number("Size: (.+)")) is not None:
        fields["size"] = size
    if stamp := lines.value(r"Timestamp:\s*(.*)"):
        fields["timestamp"] = stamp
    if lines.take("Raw disk-file SHA1sum:"):
        fields["raw_disk_file_sha1sum"] = lines.expect(r"([0-9a-fA-F]+)")[1]
    for pattern, field in (
        ("Header size: (.+?) bytes", "header_size_bytes"),
        ("Package type: (.+)", "package_type"),
        ("Package flags: (.+)", "package_flags"),
        ("Header version: (.+)", "header_version"),
    ):
        if (value := lines.number(pattern)) is not None:
            fields[field] = value
    if lines.next_line == "Internal package information:":
        fields["internal_package_information"] = _internal(lines)
    if boot := lines.take(r"Package is (not )?bootable\."):
        fields["bootable"] = not boot[1]
    return cast(PackageFile, fields)


def _smu(lines: Lines, result: ShowInstallPackageResult) -> None:
    for label, field in (
        ("SMU ID", "smu_id"),
        ("SMU Type", "smu_type"),
        ("SMU Compatible with Version", "smu_compatible_with_version"),
        ("SMUImpact", "smu_impact"),
    ):
        if value := lines.value(rf"{label}:\s*(.*)"):
            cast(dict, result)[field] = value


@register(
    OS.CISCO_IOSXE,
    r"show install package (?P<file_path>[^\s|]+)",
    doc_template="show install package <file-path>",
)
class ShowInstallPackageParser(
    BaseParser[ShowInstallPackageResult, "ShowInstallPackageResultWithNulls"]
):
    """Parse show install package output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowInstallPackageResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        name = lines.expect("Name: (.+)")[1]
        version = lines.expect("Version: (.+)")[1]
        platform = lines.expect("Platform: (.+)")[1]
        kind = lines.expect("Package Type: (.+)")[1]
        defect = lines.value(r"Defect ID:\s*(.*)")
        state = lines.expect("Package State: (.+)")[1]
        supersedes = lines.take(r"Supersedes List:(?: \{\})?")
        fixes = lines.take(r"SMU Fixes List:(?: \{\})?")
        result = ShowInstallPackageResult(
            name=name,
            version=version,
            platform=platform,
            package_type=kind,
            package_state=state,
        )
        if defect:
            result["defect_id"] = defect
        if supersedes and supersedes[0].endswith("{}"):
            result["supersedes_list"] = []
        if fixes and fixes[0].endswith("{}"):
            result["smu_fixes_list"] = []
        _smu(lines, result)
        if lines.next_line.startswith("Package:"):
            result["package_file"] = _file(lines)
        lines.finish()
        return result
