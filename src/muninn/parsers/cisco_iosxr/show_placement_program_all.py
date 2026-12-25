"""Parse IOS-XR show placement program all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import (
    columns,
    integers,
    table_row,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_placement_program_all import (
        ShowPlacementProgramAllResultWithNulls,
    )


ProgramName = Annotated[str, SchemaDoc("Program name.")]
InstanceName = Annotated[str, SchemaDoc("Program instance in parentheses.")]


class Placement(TypedDict):
    """Placement group, job ID and active and standby locations."""

    group: str
    jid: NotRequired[int]
    active: NotRequired[str]
    active_state: NotRequired[str]
    standby: NotRequired[str]
    standby_state: NotRequired[str]


class Program(TypedDict):
    """Placement of a program or its named instances."""

    placement: NotRequired[Placement]
    instances: NotRequired[dict[InstanceName, Placement]]


class ShowPlacementProgramAllResult(TypedDict):
    """Placement by program."""

    programs: dict[ProgramName, Program]


def _add_program(lines: Lines, programs: dict[str, Program], starts: list[int]) -> None:
    line = table_row(lines, r"\S+")
    fields = columns(line, *starts)
    if any(" " in fields[i] for i in (0, 1, 2, 3, 5)) or not fields[1]:
        fields = line.split()
    if len(fields) != 7:
        raise ValueError(line)
    name, group, jid, active, state, standby, backup = fields
    row = re.fullmatch(r"([^\s()]+)(?:\(([^()]+)\))?", name)
    if not row or not group or " " in group or not (state or backup):
        raise ValueError(line)
    entry = cast(Placement, integers(line, jid=jid))
    entry["group"] = group
    if active and not placeholder(active):
        entry["active"] = active
    if state and not placeholder(state):
        entry["active_state"] = state
    if standby and not placeholder(standby):
        entry["standby"] = standby
    if backup and not placeholder(backup):
        entry["standby_state"] = backup
    program = programs.setdefault(row[1], Program())
    if row[2]:
        instances = program.setdefault("instances", {})
        check_new(instances, row[2], line)
        instances[row[2]] = entry
    else:
        check_new(program, "placement", line)
        program["placement"] = entry


@register(OS.CISCO_IOSXR, "show placement program all")
class ShowPlacementProgramAllParser(
    BaseParser[ShowPlacementProgramAllResult, "ShowPlacementProgramAllResultWithNulls"]
):
    """Parse show placement program all on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPlacementProgramAllResult:
        """Return placement program all data from the CLI output."""
        lines = Lines(without_prompt(output))
        if lines.take(r"Display program related information\..+"):
            lines.require(r"perceived by the placement daemon\.")
            lines.require("-+")
            lines.require("Process Information")
            lines.require("-+")
        heading = lines.require(
            r"Program\s+Group\s+jid\s+Active\s+Active-state\s+Standby\s+Standby-state"
        )
        lines.require("-+")
        starts = [m.start() for m in re.finditer(r"\S+", heading[0])][1:]
        programs: dict[str, Program] = {}
        while lines.line and not lines.take("-+"):
            _add_program(lines, programs, starts)
        if lines.line or not programs:
            raise ValueError(lines.line or "No program placements")
        return {"programs": programs}
