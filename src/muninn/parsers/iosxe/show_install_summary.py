"""Parse IOS-XE show install summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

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
_TIMER = re.compile(r"Auto abort timer: (.+?)(?:, time before rollback - (\S+))?")


def _timer(line: str, result: ShowInstallSummaryResult) -> None:
    match = _TIMER.fullmatch(line)
    if not match or "auto_abort_timer" in result:
        raise ValueError(f"Invalid timer: {line}")
    result["auto_abort_timer"] = match[1]
    if match[2]:
        result["time_before_rollback"] = match[2]


@register(OS.CISCO_IOSXE, r"show install summary")
class ShowInstallSummaryParser(
    BaseParser[ShowInstallSummaryResult, "ShowInstallSummaryResultWithNulls"]
):
    """Parse install summary data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowInstallSummaryResult:
        """Extract the reported values."""
        result = ShowInstallSummaryResult(packages={})
        groups = result["packages"]
        current = None
        in_table = False
        for raw in output.splitlines():
            line = raw.strip()
            if match := _GROUP.fullmatch(line):
                group = match[1].strip()
                if not group or group in groups:
                    raise ValueError(f"Repeated group {group}")
                current = groups[group] = {}
                in_table = False
            elif re.match(r"\[.*Installed Package", line):
                raise ValueError(f"Invalid installation group: {line}")
            elif line.split() == ["Type", "St", "Filename/Version"]:
                in_table = True
            elif line.startswith("Auto abort timer:"):
                in_table = False
                _timer(line, result)
            elif in_table and re.match(
                r"[\w./-]+\s{2,}|[A-Z0-9./-]+\s+\S(?:\s|$)", line
            ):
                kind, state, filename = line.split()
                if current is None:
                    raise ValueError(f"Invalid package: {line}")
                current.setdefault(kind, {}).setdefault(filename, []).append(state)
        if not groups or not all(groups.values()):
            raise ValueError("Missing installed packages")
        return result
