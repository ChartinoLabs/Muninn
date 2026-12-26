"""Parse full-format Linux process listings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.ps_ef import PsEfResultWithNulls

Pid = Annotated[str, SchemaDoc("Process ID.")]


class Process(TypedDict):
    """Process owner, parent, CPU usage, start time, and command line."""

    uid: str
    ppid: int
    cpu: NotRequired[int]
    stime: str
    tty: NotRequired[str]
    time: str
    command: str


class PsEfResult(TypedDict):
    """Processes keyed by PID."""

    processes: dict[Pid, Process]


_ROW = re.compile(r"(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)")


@register(OS.LINUX, "ps -ef")
class PsEfParser(BaseParser[PsEfResult, "PsEfResultWithNulls"]):
    """Read a full process listing."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> PsEfResult:
        """Preserve internal spaces and arguments in CMD."""
        lines = command_lines(output, cls.command)
        if not lines or lines[0].split() != "UID PID PPID C STIME TTY TIME CMD".split():
            raise ValueError("Missing ps header")
        processes: dict[str, Process] = {}
        for line in lines[1:]:
            row = _ROW.fullmatch(line.strip())
            if not row or row[2] in processes:
                raise ValueError(f"Invalid or repeated process: {line}")
            entry = Process(
                uid=row[1],
                ppid=int(row[3]),
                stime=row[5],
                time=row[7],
                command=row[8],
            )
            if populated(row[4]):
                if not row[4].isdecimal():
                    raise ValueError(f"Invalid CPU usage: {line}")
                entry["cpu"] = int(row[4])
            if row[6] != "?" and populated(row[6]):
                entry["tty"] = row[6]
            processes[row[2]] = entry
        if not processes:
            raise ValueError("No processes found")
        return PsEfResult(processes=processes)
