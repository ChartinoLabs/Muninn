"""Parse IOS-XE active RP process details."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, read_fields
from ._security import Lines
from .show_platform_software_yang_management_process import ProcessName
from .show_processes_memory_platform_sorted import ProcessId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_process_list_rp_active_name import (
        ShowPlatformSoftwareProcessListRpActiveNameResultWithNulls,
    )


class Process(TypedDict, total=False):
    """Process identifiers, scheduling, and memory usage."""

    parent_process_id: int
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


class ShowPlatformSoftwareProcessListRpActiveNameResult(TypedDict):
    """Process details by name and process ID."""

    processes: dict[ProcessName, dict[ProcessId, Process]]


_LABELS = {key.replace("_", " ").capitalize(): key for key in Process.__annotations__}


@register(
    OS.CISCO_IOSXE,
    r"show platform software process list RP active name (?P<process>[^\s|]+)",
    doc_template="show platform software process list RP active name <process>",
)
class ShowPlatformSoftwareProcessListRpActiveNameParser(
    BaseParser[
        ShowPlatformSoftwareProcessListRpActiveNameResult,
        "ShowPlatformSoftwareProcessListRpActiveNameResultWithNulls",
    ]
):
    """Parse active RP process details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareProcessListRpActiveNameResult:
        """Read active RP process details."""
        lines = cli_lines(output)
        result = ShowPlatformSoftwareProcessListRpActiveNameResult(processes={})
        for header, rows in blocks(lines, r"Name:\s+(.+)"):
            fields = Lines.from_rows(rows)
            pid = fields.expect(r"Process id\s*:\s*(\d+)")
            values = read_fields(
                list(fields.rows),
                _LABELS,
                set(_LABELS.values()) - {"status", "priority"},
                strict=True,
            )
            if "priority" in values:
                try:
                    values["priority"] = int(values["priority"])
                except ValueError as exc:
                    row = next(line for line in rows if line.startswith("Priority"))
                    raise ValueError(f"Invalid priority: {row}") from exc
            add(
                result["processes"].setdefault(header[1], {}),
                pid[1],
                cast(Process, values),
                pid[0],
            )
        if not result["processes"]:
            raise ValueError("Missing process details")
        return result
