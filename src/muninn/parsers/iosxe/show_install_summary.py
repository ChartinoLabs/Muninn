"""Parse IOS-XE show install summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import is_placeholder, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_install_summary import (
        ShowInstallSummaryResultWithNulls,
    )

InstallGroup = Annotated[
    str,
    SchemaDoc(
        "Switches or route processors listed together in the installation heading."
    ),
]
PackageType = Annotated[str, SchemaDoc("Package type, such as `IMG` or `SMU`.")]
PackageIdentifier = Annotated[str, SchemaDoc("Package filename or version.")]


class ShowInstallSummaryResult(TypedDict):
    """Packages by installation group, type and filename or version."""

    packages: dict[InstallGroup, dict[PackageType, dict[PackageIdentifier, list[str]]]]
    auto_abort_timer: NotRequired[str]
    time_before_rollback: NotRequired[str]


_GROUP = re.compile(r"\[([^\]]+)\] Installed Package\(s\) Information:")
_FILTERED_GROUP = re.compile(r"\[([^\]]+)\] \S+ Package\(s\) Information:")
_TIMER = re.compile(r"Auto abort timer: (.+?)(?:, time before rollback - (\S+))?")


def _timer(line: str, result: ShowInstallSummaryResult) -> None:
    match = _TIMER.fullmatch(line)
    if not match or "auto_abort_timer" in result:
        raise ValueError(f"Invalid timer: {line}")
    result["auto_abort_timer"] = match[1]
    if match[2]:
        result["time_before_rollback"] = match[2]


_LEGEND = {
    "State (St): I - Inactive, U - Activated & Uncommitted,",
    "C - Activated & Committed, D - Deactivated & Uncommitted",
}


def add_package(
    line: str, current: dict[str, dict[str, list[str]]] | None, *, strict: bool
) -> None:
    """Add a package row from a summary, filtered report, or rollback table."""
    # The released summary ignores unrelated lines and preserves repeated states.
    if not strict and not re.match(r"[\w./-]+\s{2,}|[A-Z0-9./-]+\s+\S(?:\s|$)", line):
        return
    match = re.fullmatch(r"(\S+)\s+(\S+)\s+(\S+)", line)
    if current is None or not match:
        raise ValueError(f"Invalid package: {line}")
    kind, state, filename = match.groups()
    # A compact row uses a single state code. Longer states need the St column.
    if strict and len(state) > 1 and (match.start(2) < 6 or match.start(3) < 11):
        raise ValueError(f"Invalid package: {line}")
    states = current.setdefault(kind, {}).setdefault(filename, [])
    if strict and state in states:
        raise ValueError(f"Duplicate package: {line}")
    if not strict or not is_placeholder(state):
        states.append(state)


def _validated(
    result: ShowInstallSummaryResult, *, strict: bool
) -> ShowInstallSummaryResult:
    if strict:
        if is_placeholder(result.get("auto_abort_timer", "")):
            result.pop("auto_abort_timer", None)
        if is_placeholder(result.get("time_before_rollback", "")):
            result.pop("time_before_rollback", None)
    if not result["packages"] or not all(result["packages"].values()):
        raise ValueError("Missing installed packages")
    return result


@register(OS.CISCO_IOSXE, "show install summary")
class ShowInstallSummaryParser(
    BaseParser[ShowInstallSummaryResult, "ShowInstallSummaryResultWithNulls"]
):
    """Parse install summary data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowInstallSummaryResult:
        """Extract the reported values."""
        return cls.parse_packages(output.splitlines(), strict=False)

    @staticmethod
    def parse_packages(lines: list[str], *, strict: bool) -> ShowInstallSummaryResult:
        """Read the same table with command-specific row validation."""
        result = ShowInstallSummaryResult(packages={})
        groups = result["packages"]
        current = None
        in_table = False
        heading = _FILTERED_GROUP if strict else _GROUP
        for raw in lines:
            line = raw.strip()
            if not line or SEPARATOR_DASH_RE.fullmatch(line) or line in _LEGEND:
                continue
            if match := heading.fullmatch(line):
                group = match[1].strip()
                if not group or group in groups:
                    raise ValueError(f"Invalid installation group: {line}")
                current = groups[group] = {}
                in_table = False
            elif re.match(r"\[.*Installed Package", line):
                raise ValueError(f"Invalid installation group: {line}")
            elif line.split() == ["Type", "St", "Filename/Version"]:
                in_table = True
            elif line.startswith("Auto abort timer:"):
                in_table = False
                _timer(line, result)
            elif in_table:
                add_package(line, current, strict=strict)
            elif strict:
                raise ValueError(f"Invalid installation row: {line}")
        return _validated(result, strict=strict)


@register(OS.CISCO_IOSXE, "show install active")
@register(OS.CISCO_IOSXE, "show install committed")
@register(OS.CISCO_IOSXE, "show install inactive")
@register(OS.CISCO_IOSXE, "show install uncommitted")
class ShowInstallFilteredParser(
    BaseParser[ShowInstallSummaryResult, "ShowInstallSummaryResultWithNulls"]
):
    """Use the summary parser with strict validation for filtered reports."""

    tags: ClassVar[frozenset[ParserTag]] = ShowInstallSummaryParser.tags

    @classmethod
    def parse(cls, output: str) -> ShowInstallSummaryResult:
        """Only the filtered commands require every package row to be recognized."""
        lines = system_lines(
            output,
            "show install uncommitted",
            "show install inactive",
            "show install active",
            "show install committed",
        )
        return ShowInstallSummaryParser.parse_packages(lines, strict=True)
