"""Parse IOS XR show install active summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import check_new, placeholder
from muninn.parsers.cisco_iosxr._igp_lines import NUMBER, Lines
from muninn.parsers.cisco_iosxr.show_install_active import read_disk_packages
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_install_active_summary import (
        ActiveSummaryWithNulls,
    )

PackageName = Annotated[str, SchemaDoc("Package name.")]


class DefaultProfile(TypedDict, total=False):
    """SDRs and packages in the default profile."""

    sdrs: list[str]
    active_packages: list[str]


class ActivePackage(TypedDict, total=False):
    """Details printed after a package name."""

    version: str
    boot_image: bool


class ActiveSummary(TypedDict, total=False):
    """Software release and optional package versions."""

    default_profile: DefaultProfile
    package_count: int
    active_packages: dict[PackageName, ActivePackage]
    label: str
    packages: dict[PackageName, str]


def _profile(lines: Lines) -> DefaultProfile:
    profile: DefaultProfile = {}
    if lines.take("SDRs:"):
        sdrs = profile["sdrs"] = []
        while name := lines.take(r"[^:\s]+"):
            if name[0] in sdrs:
                raise ValueError(f"Duplicate SDR {name[0]}")
            sdrs.append(name[0])
    if lines.line == "Active Packages:":
        profile["active_packages"] = read_disk_packages(lines)
    if lines.line or not profile:
        raise ValueError(lines.line or "Missing default profile data")
    return profile


def _counted_packages(lines: Lines, count: str) -> ActiveSummary:
    packages: dict[str, ActivePackage] = {}
    while lines.line:
        row = lines.require(r"(\S+)(?: version=(\S+))?( \[Boot image\])?")
        check_new(packages, row[1], row[0])
        package = packages[row[1]] = ActivePackage()
        if row[2] and not placeholder(row[2]):
            package["version"] = row[2]
        if row[3]:
            package["boot_image"] = True
    result = ActiveSummary(active_packages=packages)
    if count.isdecimal():
        result["package_count"] = int(count)
    return result


@register(OS.CISCO_IOSXR, r"show install active summary")
class ShowInstallActiveSummaryParser(
    BaseParser[ActiveSummary, "ActiveSummaryWithNulls"]
):
    """Read release labels and optional package versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ActiveSummary:
        """Read release labels and optional package versions."""
        label = re.search(r"(?m)^\s*Label\s*:\s*(\S+)", output)
        header = re.search(r"(?m)^\s*Optional Packages\s+Version\s*$", output)
        if not label or not header:
            lines = Lines(output)
            if lines.take("Default Profile:"):
                return {"default_profile": _profile(lines)}
            if count := lines.take(rf"Active Packages:\s+{NUMBER}"):
                return _counted_packages(lines, count[1])
            raise ValueError("Missing release or optional package header")
        packages: dict[str, str] = {}
        for line in output[header.end() :].splitlines():
            if row := re.fullmatch(r"([\w.][\w.-]*)\s+(\S+)", line.strip()):
                if row[1] in packages:
                    raise ValueError(f"Duplicate package {row[1]}")
                packages[row[1]] = row[2]
        if not packages:
            raise ValueError("No optional packages")
        return {"label": label[1], "packages": packages}
