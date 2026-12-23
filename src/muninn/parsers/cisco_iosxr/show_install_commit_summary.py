"""Parse IOS-XR show install commit summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_install_commit_summary import SummaryWithNulls

PackageName = Annotated[str, SchemaDoc("Package name.")]
BugId = Annotated[str, SchemaDoc("Cisco bug ID.")]


class CommittedPackage(TypedDict):
    """Details printed after a package name."""

    version: NotRequired[str]
    boot_image: NotRequired[bool]


class Summary(TypedDict, total=False):
    """Committed release, packages and fixes."""

    package_count: int
    committed_packages: dict[PackageName, CommittedPackage]
    xr_packages: int
    all_packages: int
    label: str
    software_hash: str
    optional_packages: dict[PackageName, str]
    mandatory_packages_with_committed_bugfixes: dict[PackageName, str]
    fix_count: int
    committed_fixes: dict[BugId, list[str]]


def _read_release(line: str, result: Summary) -> None:
    if m := re.fullmatch(r"Committed Packages:\s+XR:\s+(\d+)\s+All:\s+(\d+)", line):
        result.update(xr_packages=int(m[1]), all_packages=int(m[2]))
    elif re.match(r"Committed Packages:\s+XR:", line):
        raise ValueError(f"Invalid package counts: {line}")
    elif line.startswith("Committed Fixes (count"):
        raise ValueError(f"Malformed committed fixes count: {line}")
    elif re.match(r"Label ?: ", line):
        result["label"] = line.partition(":")[2].strip()
    elif line.startswith("Software Hash: "):
        result["software_hash"] = line.partition(":")[2].strip()


def _read_committed_packages(output: str, result: Summary) -> None:
    """Read the counted package list, which ends at a blank line."""
    header = re.search(r"(?m)^[ \t]*Committed Packages: (\d+)[ \t\r]*$", output)
    if not header:
        return
    result["package_count"] = int(header[1])
    packages = result.setdefault("committed_packages", {})
    for line in map(str.strip, output[header.end() + 1 :].splitlines()):
        if not line:
            break
        row = re.fullmatch(r"(\S+)(?: version=(\S+))?( \[Boot image\])?", line)
        if not row or row[1] in packages:
            raise ValueError(f"Invalid committed package: {line}")
        package = packages[row[1]] = CommittedPackage()
        if row[2]:
            package["version"] = row[2]
        if row[3]:
            package["boot_image"] = True


def _start_fixes(result: Summary, count: int) -> None:
    if "fix_count" in result:
        raise ValueError("Duplicate committed fixes section")
    result["fix_count"] = count
    if count == 0:
        result["committed_fixes"] = {}


def _read_fix(line: str, result: Summary) -> None:
    fix, _, names = line.partition(":")
    packages = [name.strip() for name in names.split(",")]
    if (
        "fix_count" not in result
        or not re.fullmatch(r"CSC\w+", fix)
        or not all(len(name.split()) == 1 for name in packages)
    ):
        raise ValueError(f"Invalid committed fix: {line}")
    previous = result.setdefault("committed_fixes", {}).setdefault(fix, [])
    if set(previous).intersection(packages):
        raise ValueError(f"Duplicate package for {fix}")
    previous.extend(packages)


@register(OS.CISCO_IOSXR, "show install commit summary")
class ShowInstallCommitSummaryParser(BaseParser[Summary, "SummaryWithNulls"]):
    """Parse show install commit summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> Summary:
        """Read IOS-XR install commit summary output."""
        result: Summary = {}
        _read_committed_packages(output, result)
        packages: dict[str, str] | None = None
        output = re.sub(r",\r?\n[ \t]+(?=[\w.-]+(?:,|\s|$))", ", ", output)
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Optional Packages"):
                packages = result.setdefault("optional_packages", {})
            elif line.startswith("Mandatory Packages with Committed Bugfixes"):
                packages = result.setdefault(
                    "mandatory_packages_with_committed_bugfixes", {}
                )
            elif m := re.fullmatch(r"Committed Fixes \(count: (\d+)\):", line):
                _start_fixes(result, int(m[1]))
                packages = None
            elif line.endswith(" Version"):
                packages = None
            elif packages is not None and re.match(
                r"(?:xr-[\w.-]+(?:\s|$)|[\w.-]+\s{2,}\S|[\w.-]+\s+\d+\.)", line
            ):
                name, version = line.split()
                if name in packages:
                    raise ValueError(f"Duplicate package {name}")
                packages[name] = version
            elif re.match(r"CSC\w+\b", line):
                _read_fix(line, result)
            else:
                _read_release(line, result)
        if not result:
            raise ValueError("No committed release information")
        return result
