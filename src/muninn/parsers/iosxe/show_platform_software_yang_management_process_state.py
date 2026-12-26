"""Parse IOS-XE 'show platform software yang-management process state' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add
from ._security import Lines, has_value, report_rows
from .show_platform_software_yang_management_process import ProcessName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_yang_management_process_state import (  # noqa: E501
        ShowPlatformSoftwareYangManagementProcessStateResultWithNulls,
    )


class ProcessState(TypedDict):
    """Status and management state as printed for a process."""

    status: NotRequired[str]
    state: NotRequired[str]


class ShowPlatformSoftwareYangManagementProcessStateResult(TypedDict):
    """ConfD status and the per-process state table."""

    confd_status: NotRequired[str]
    processes: dict[ProcessName, ProcessState]


# Console messages can run directly into the ConfD heading.
_CONFIG_LOG = r"\*\w+ +\d+ [\d:.]+: %SYS-5-CONFIG_I: Configured from console by console"


def _process(lines: Lines, header: re.Match[str]) -> tuple[str, ProcessState]:
    raw = lines.rows.popleft().rstrip()
    if (
        len(raw) >= header.start(1)
        and re.fullmatch(r"\s*\S+", raw)
        and lines.next_line.startswith("  ")
    ):
        raw += " " + lines.rows.popleft().strip()
    row = re.fullmatch(r"\s*(\S+)\s+(\S+(?: \S+)*)(?:\s{2,}(.+))?", raw)
    if not row or row.start(2) < header.start(1) - 1:
        raise ValueError(f"Invalid process state: {raw}")
    status, state = row[2], row[3]
    if not state and row.start(2) >= header.start(2):
        status, state = "", status
    entry = ProcessState()
    if has_value(status):
        entry["status"] = status
    if state and has_value(state):
        entry["state"] = state
    return row[1], entry


@register(OS.CISCO_IOSXE, "show platform software yang-management process state")
class ShowPlatformSoftwareYangManagementProcessStateParser(
    BaseParser[
        ShowPlatformSoftwareYangManagementProcessStateResult,
        "ShowPlatformSoftwareYangManagementProcessStateResultWithNulls",
    ]
):
    """Parse 'show platform software yang-management process state' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareYangManagementProcessStateResult:
        """Read multiword statuses and states in separate columns."""
        rows = report_rows(
            output, "show platform software yang-management process state"
        )
        lines = Lines.from_rows([row.rstrip() for row in rows])
        while lines.take(r"\s*" + _CONFIG_LOG):
            pass
        result = ShowPlatformSoftwareYangManagementProcessStateResult(processes={})
        if status := lines.value(rf"\s*(?:{_CONFIG_LOG})?Confd Status:\s*(.*)"):
            result["confd_status"] = status
        header = lines.expect(r"\s*Process\s+(Status)\s+(State)")
        lines.expect(r"\s*-{3,}")
        while lines.rows:
            raw = lines.next_line
            name, entry = _process(lines, header)
            add(result["processes"], name, entry, raw)
        if not result["processes"]:
            raise ValueError("Missing YANG process states")
        return result
