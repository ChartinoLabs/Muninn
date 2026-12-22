"""Parser for 'show ip ospf database dist-ls-pending' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_database_dist_ls_pending import (
        ShowIpOspfDatabaseDistLsPendingResultWithNulls,
    )

ProcessId = Annotated[str, SchemaDoc("OSPF process number.")]

_PROCESS_RE = re.compile(r"^\s*OSPF Router with ID \((\S+)\) \(Process ID (\d+)\)\s*$")


class ProcessEntry(TypedDict):
    """Schema for a single OSPF process in dist-ls-pending output."""

    router_id: str


class ShowIpOspfDatabaseDistLsPendingResult(TypedDict):
    """Schema for 'show ip ospf database dist-ls-pending' parsed output."""

    processes: dict[ProcessId, ProcessEntry]


@register(OS.CISCO_IOSXE, "show ip ospf database dist-ls-pending")
class ShowIpOspfDatabaseDistLsPendingParser(
    BaseParser[
        ShowIpOspfDatabaseDistLsPendingResult,
        "ShowIpOspfDatabaseDistLsPendingResultWithNulls",
    ],
):
    """Parser for 'show ip ospf database dist-ls-pending' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseDistLsPendingResult:
        """Parse 'show ip ospf database dist-ls-pending' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed data with OSPF processes keyed by process ID.

        Raises:
            ValueError: If no OSPF processes are found in the output.
        """
        processes: dict[str, ProcessEntry] = {}

        for line in output.splitlines():
            m = _PROCESS_RE.match(line)
            if m:
                router_id = m.group(1)
                process_id = m.group(2)
                processes[process_id] = {"router_id": router_id}

        if not processes:
            msg = "No OSPF processes found in output"
            raise ValueError(msg)

        return {"processes": processes}
