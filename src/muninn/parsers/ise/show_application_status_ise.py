"""Parse ISE services without restart-dependent process IDs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_application_status_ise import (
        ShowApplicationStatusIseResultWithNulls,
    )

ProcessName = Annotated[str, SchemaDoc("Process name.")]


class Process(TypedDict):
    """Service state, including disabled services."""

    state: str


class ShowApplicationStatusIseResult(TypedDict):
    """ISE services keyed by their full display name."""

    processes: dict[ProcessName, Process]


@register(OS.CISCO_ISE, "show application status ise")
class ShowApplicationStatusIseParser(
    BaseParser[
        ShowApplicationStatusIseResult, "ShowApplicationStatusIseResultWithNulls"
    ]
):
    """Read the service table, including multiword states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowApplicationStatusIseResult:
        """Discard both individual PIDs and database process counts."""
        processes: dict[str, Process] = {}
        for line in output.splitlines():
            line = line.strip()
            if not line.strip("-") or line.startswith("ISE PROCESS NAME"):
                continue
            line = re.sub(r"\s+\d+(?: PROCESSES)?$", "", line)
            row = re.split(r"\s{2,}|\t", line, maxsplit=1)
            if len(row) < 2 or row[0] in processes:
                raise ValueError(f"Invalid or duplicate service: {line}")
            processes[row[0]] = Process(state=row[1].lower())
        if not processes:
            raise ValueError("No ISE processes")
        return ShowApplicationStatusIseResult(processes=processes)
