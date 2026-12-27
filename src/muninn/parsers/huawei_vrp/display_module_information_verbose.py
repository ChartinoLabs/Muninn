"""Parse Huawei VRP 'display module-information verbose' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import count, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_module_information_verbose import (
        DisplayModuleInformationVerboseResultWithNulls,
    )

ModuleName = Annotated[str, SchemaDoc("Module name.")]
SlotId = Annotated[str, SchemaDoc("Board slot ID.")]
CpuId = Annotated[str, SchemaDoc("CPU ID within the slot.")]
ProcessName = Annotated[str, SchemaDoc("Process name.")]


class Module(TypedDict, total=False):
    """Installed module package."""

    version: str
    install_time: str
    package_name: str


class BoardEntry(TypedDict, total=False):
    """Module file in effect for a process."""

    type: str
    file_name: str
    effective_time: str


BoardTable = dict[SlotId, dict[CpuId, dict[ProcessName, dict[ModuleName, BoardEntry]]]]


class DisplayModuleInformationVerboseResult(TypedDict):
    """Module inventory, patch error count and board information."""

    modules: dict[ModuleName, Module]
    module_total: NotRequired[int]
    patch_error_total: NotRequired[int]
    boards: NotRequired[BoardTable]
    board_total: NotRequired[int]


def _table(rows: list[str], heading: str) -> tuple[list[str], int | None]:
    if not rows or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Expected {heading}, got {rows[:1]}")
    rows.pop(0)
    for i, row in enumerate(rows):
        if total := re.fullmatch(r"Total\s*=\s*(\S+)", row):
            data = rows[:i]
            del rows[: i + 1]
            return data, count(total[1], row)
    raise ValueError(f"Missing total for {heading}: {rows}")


_TIME = r"(\d{4}-\d{2}-\d{2}\s+\d+:\d+:\d+(?:\.\d+)?|(?i:--?|n/a|none|unknown|not set))"


def _boards(rows: list[str]) -> tuple[BoardTable, int | None]:
    data, total = _table(
        rows, "SlotID/CpuID ProcName Type FileName EffectiveTime Module"
    )
    boards: BoardTable = {}
    for row in data:
        match = re.fullmatch(
            rf"(\d+)/(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+{_TIME}\s+(\S+)", row
        )
        if not match:
            raise ValueError(f"Invalid board row: {row}")
        slot, cpu, process, kind, file, time, module = match.groups()
        processes = boards.setdefault(slot, {}).setdefault(cpu, {})
        entry = BoardEntry()
        if populated(kind):
            entry["type"] = kind
        if populated(file):
            entry["file_name"] = file
        if populated(time):
            entry["effective_time"] = time
        insert(processes.setdefault(process, {}), module, entry, row)
    return boards, total


def _modules(rows: list[str]) -> dict[str, Module]:
    modules: dict[str, Module] = {}
    for row in rows:
        match = re.fullmatch(rf"(\S+)\s+(\S+)\s+{_TIME}\s+(\S+)", row)
        if not match:
            raise ValueError(f"Invalid module row: {row}")
        entry = Module()
        if populated(match[2]):
            entry["version"] = match[2]
        if populated(match[3]):
            entry["install_time"] = match[3]
        if populated(match[4]):
            entry["package_name"] = match[4]
        insert(modules, match[1], entry, row)
    return modules


@register(OS.HUAWEI_VRP, "display module-information verbose")
class DisplayModuleInformationVerboseParser(
    BaseParser[
        DisplayModuleInformationVerboseResult,
        "DisplayModuleInformationVerboseResultWithNulls",
    ]
):
    """Parse 'display module-information verbose'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> DisplayModuleInformationVerboseResult:
        """Read the reported module information verbose data."""
        rows = [row for row in lines(output) if not re.fullmatch(r"\*{3,}", row)]
        if not rows or rows.pop(0) != "Module Information":
            raise ValueError("Missing Module Information")
        data, total = _table(rows, "Module Version InstallTime PackageName")
        result = DisplayModuleInformationVerboseResult(modules=_modules(data))
        if total is not None:
            result["module_total"] = total
        if (
            rows
            and rows[0].strip("* ") == "Information about patch errors is as follows:"
        ):
            rows.pop(0)
            errors, error_total = _table(rows, "SlotID/CpuID CurrentVersion")
            if errors != ["No patch error occurs on any board"]:
                raise ValueError(f"Unexpected patch error data: {errors}")
            if error_total is not None:
                result["patch_error_total"] = error_total
        if rows and rows[0] == "Board Info :":
            rows.pop(0)
            result["boards"], board_total = _boards(rows)
            if board_total is not None:
                result["board_total"] = board_total
        if rows:
            raise ValueError(f"Unexpected module information: {rows}")
        return result
