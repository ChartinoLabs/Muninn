"""Parse 'tool profile' on MikroTik RouterOS."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import add, lines
from ._print_table import continuation

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.tool_profile import ToolProfileResultWithNulls


TaskName = Annotated[str, SchemaDoc("Profile task name or printed total.")]


class Task(TypedDict):
    """Usage as printed, with the CPU column when populated."""

    cpu: NotRequired[str]
    usage: NotRequired[str]


class ToolProfileResult(TypedDict):
    """CPU usage indexed by task name."""

    tasks: dict[TaskName, Task]


@register(OS.MIKROTIK_ROUTEROS, "tool profile without-paging")
@register(OS.MIKROTIK_ROUTEROS, "tool profile")
class ToolProfileParser(BaseParser[ToolProfileResult, "ToolProfileResultWithNulls"]):
    """Read CPU usage by task, including the printed total."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ToolProfileResult:
        """Parse 'tool profile' output."""
        rows = deque(lines(output))
        header = rows.popleft() if rows else ""
        if header.split() != ["NAME", "CPU", "USAGE"]:
            raise ValueError(f"Invalid profile heading: {header}")
        cpu, usage = header.index("CPU"), header.index("USAGE")
        tasks: dict[str, Task] = {}
        while rows:
            line = rows.popleft()
            tail = continuation(rows, line, cpu)
            name = (line if tail else line[:cpu]).strip()
            line = tail or line
            start = usage
            while start > cpu and start < len(line) and not line[start - 1].isspace():
                start -= 1
            value = line[start:].strip()
            if not name or not value:
                raise ValueError(f"Invalid profile row: {line}")
            task = Task()
            if populated(value):
                if not re.fullmatch(r"\d+(?:\.\d+)?%", value):
                    raise ValueError(f"Invalid profile usage: {line}")
                task["usage"] = value
            if populated(number := line[cpu:start].strip()):
                task["cpu"] = number
            add(tasks, name, task, line)
        if not tasks:
            raise ValueError("No tasks found")
        return {"tasks": tasks}
