"""Parser for 'show processes' command on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import placeholder
from muninn.parsers.nxos._tables import NUMBER
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_processes import ShowProcessesResultWithNulls

ProcessName = Annotated[str, SchemaDoc("Process name.")]


class ProcessEntry(TypedDict):
    """Schema for a single process entry."""

    state: str
    type: str
    start_cnt: NotRequired[int]
    pid: NotRequired[int]
    pc: NotRequired[str]
    tty: NotRequired[int]


class ShowProcessesResult(TypedDict):
    """Schema for 'show processes' parsed output."""

    processes: dict[ProcessName, list[ProcessEntry]]


_ROW = re.compile(
    rf"(?P<pid>{NUMBER})\s+(?P<state>\S+)\s+(?P<pc>\S+)\s+"
    rf"(?P<start_cnt>{NUMBER})\s+(?P<tty>\S+)\s+(?P<type>\S+)\s+(?P<process>.+)"
)
_PROCESS_COLUMNS = re.compile(
    rf"{NUMBER}\s+\S+\s+(?:[a-fA-F0-9]+|-)\s+\S+\s+{NUMBER}\s+\S+"
    rf"|\S+\s+\S+\s+(?:[a-fA-F0-9]+|-)\s+{NUMBER}\s+{NUMBER}\s+\S+\s+\S+"
)


def _entry(match: re.Match[str]) -> ProcessEntry:
    entry = ProcessEntry(state=match["state"], type=match["type"])
    if not placeholder(match["pc"]):
        entry["pc"] = match["pc"]
    try:
        if not placeholder(match["pid"]):
            entry["pid"] = int(match["pid"])
        if not placeholder(match["start_cnt"]):
            entry["start_cnt"] = int(match["start_cnt"])
        if not placeholder(match["tty"]):
            entry["tty"] = int(match["tty"])
    except ValueError as exc:
        raise ValueError(f"Invalid process row: {match[0]}") from exc
    return entry


@register(OS.CISCO_NXOS, "show processes")
class ShowProcessesParser(
    BaseParser[ShowProcessesResult, "ShowProcessesResultWithNulls"]
):
    """Parser for 'show processes' command.

    Example output:
        PID    State  PC        Start_cnt    TTY   Type  Process
        -----  -----  --------  -----------  ----  ----  -------------
            1      S  b8dffed3            1     -     O  init
            -     NR         -            0     -     X  ldap
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProcessesResult:
        """Parse 'show processes' output.

        Args:
            output: Raw CLI output from 'show processes' command.

        Returns:
            Parsed data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        processes: dict[str, list[ProcessEntry]] = {}

        for line in output.splitlines():
            row = line.strip()
            if match := _ROW.fullmatch(row):
                processes.setdefault(match["process"], []).append(_entry(match))
            elif _PROCESS_COLUMNS.match(row):
                raise ValueError(f"Invalid process row: {row}")

        if not processes:
            msg = "No process entries found in output"
            raise ValueError(msg)

        return {"processes": processes}
