"""Parse IOS-XE process details selected by name."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, is_placeholder, read_fields
from .show_processes_memory_platform_sorted import ProcessId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_process_list_name import (
        ShowPlatformSoftwareProcessListNameResultWithNulls,
    )


class ProcessDetail(TypedDict, total=False):
    """Process identity, status, times, and memory use."""

    name: str
    ppid: int
    group_id: int
    status: str
    session_id: int
    user_time: int
    kernel_time: int
    priority: int
    virtual_bytes: int
    resident_pages: int
    resident_limit: int
    minor_page_faults: int
    major_page_faults: int


class ShowPlatformSoftwareProcessListNameResult(TypedDict):
    """All processes matching the requested name, keyed by PID."""

    processes: dict[ProcessId, ProcessDetail]


_LABELS = {
    "Process id": "pid",
    "Parent process id": "ppid",
    "Group id": "group_id",
    "Status": "status",
    "Session id": "session_id",
    "User time": "user_time",
    "Kernel time": "kernel_time",
    "Priority": "priority",
    "Virtual bytes": "virtual_bytes",
    "Resident pages": "resident_pages",
    "Resident limit": "resident_limit",
    "Minor page faults": "minor_page_faults",
    "Major page faults": "major_page_faults",
}
_NUMBERS = set(_LABELS.values()) - {"pid", "status"}


@register(
    OS.CISCO_IOSXE,
    r"show platform software process list F0 name (?P<process>\S+)",
    doc_template="show platform software process list F0 name <process>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software process list FP active name (?P<process>\S+)",
    doc_template="show platform software process list FP active name <process>",
)
class ShowPlatformSoftwareProcessListNameParser(
    BaseParser[
        ShowPlatformSoftwareProcessListNameResult,
        "ShowPlatformSoftwareProcessListNameResultWithNulls",
    ]
):
    """Parse process details selected by name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareProcessListNameResult:
        """Parse each named block, allowing multiple matching processes."""
        processes: dict[str, ProcessDetail] = {}
        for header, lines in blocks(cli_lines(output), r"Name:\s*(.+)"):
            fields = read_fields(lines, _LABELS, _NUMBERS, strict=True)
            pid = fields.pop("pid", None)
            if not isinstance(pid, str) or not pid.isdecimal():
                raise ValueError(
                    f"Missing or invalid process ID for {header[0]}: {lines}"
                )
            if not is_placeholder(header[1]):
                fields["name"] = header[1]
            add(processes, pid, cast(ProcessDetail, fields), f"{header[0]} PID {pid}")
        if not processes:
            raise ValueError("Missing process details")
        return {"processes": processes}
