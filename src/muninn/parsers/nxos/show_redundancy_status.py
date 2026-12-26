"""Parse 'show redundancy status' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import blocks, fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_redundancy_status import (
        ShowRedundancyStatusResultWithNulls,
    )


SupervisorId = Annotated[str, SchemaDoc("Supervisor identifier such as sup-1.")]


class Mode(TypedDict, total=False):
    """Administrative and operational redundancy modes."""

    administrative: str
    operational: str


class Supervisor(TypedDict):
    """Supervisor position and state."""

    position: str
    redundancy_state: NotRequired[str]
    supervisor_state: NotRequired[str]
    internal_state: NotRequired[str]


class ShowRedundancyStatusResult(TypedDict):
    """Redundancy modes, supervisor states, and uptime."""

    redundancy_mode: Mode
    supervisors: NotRequired[dict[SupervisorId, Supervisor]]
    system_start_time: NotRequired[str]
    system_uptime: NotRequired[str]
    kernel_uptime: NotRequired[str]
    active_supervisor_uptime: NotRequired[str]


_HEADING = re.compile(r"Redundancy mode|(This|Other) supervisor \(([^)]+)\)")
_MODES = (
    r"administrative:\s+(?P<administrative>.+)",
    r"operational:\s+(?P<operational>.+)",
)
_STATES = (
    r"Redundancy state:\s+(?P<redundancy_state>.+)",
    r"Supervisor state:\s+(?P<supervisor_state>.+)",
    r"Internal state:\s+(?P<internal_state>.+)",
)
_TIMES = (
    r"System start time:\s+(?P<system_start_time>.+)",
    r"System uptime:\s+(?P<system_uptime>.+)",
    r"Kernel uptime:\s+(?P<kernel_uptime>.+)",
    r"Active supervisor uptime:\s+(?P<active_supervisor_uptime>.+)",
)


@register(OS.CISCO_NXOS, "show redundancy status")
class ShowRedundancyStatusParser(
    BaseParser[ShowRedundancyStatusResult, "ShowRedundancyStatusResultWithNulls"]
):
    """Parse 'show redundancy status' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyStatusResult:
        """Parse 'show redundancy status' output."""
        rows = list(lines(output, "show redundancy status"))
        end = next(
            (
                i
                for i, row in enumerate(rows)
                if any(re.fullmatch(p, row) for p in _TIMES)
            ),
            len(rows),
        )
        result = fields(rows[end:], _TIMES)
        supervisors: dict[str, Supervisor] = {}
        for header, body in blocks(rows[:end], _HEADING):
            if header[0] == "Redundancy mode":
                insert(result, "redundancy_mode", fields(body, _MODES), header[0])
            else:
                entry = cast(Supervisor, fields(body, _STATES))
                entry["position"] = header[1]
                insert(supervisors, header[2], entry, header[0])
        if "redundancy_mode" not in result:
            raise ValueError("Missing redundancy mode")
        if supervisors:
            result["supervisors"] = supervisors
        return cast(ShowRedundancyStatusResult, result)
