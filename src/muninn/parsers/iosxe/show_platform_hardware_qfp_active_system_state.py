"""Parse IOS-XE QFP system and high availability state."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder, number_fields
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_system_state import (
        ShowQfpActiveSystemStateResultWithNulls,
    )


Process = Annotated[str, SchemaDoc("CPP HA client process name.")]
CppId = Annotated[str, SchemaDoc("CPP number.")]
Flag = Annotated[str, SchemaDoc("Fault manager flag name.")]


class Transition(TypedDict, total=False):
    """Current and next states."""

    current: str
    next: str


class HaState(TypedDict):
    """HA direction and role for one CPP."""

    direction: NotRequired[str]
    role: Transition


class ShowQfpActiveSystemStateResult(TypedDict):
    """Registration, states, image, threads, and fault manager flags."""

    registered: NotRequired[int]
    total: NotRequired[int]
    client_processes: dict[Process, str]
    platform_state: NotRequired[Transition]
    ha_state: NotRequired[dict[CppId, HaState]]
    client_state: NotRequired[str]
    image: NotRequired[str]
    load_count: NotRequired[int]
    load_time: NotRequired[str]
    active_threads: NotRequired[str]
    stuck_threads: NotRequired[str]
    fault_manager_flags: NotRequired[dict[Flag, bool | str]]


def _transition(current: str, following: str) -> Transition:
    state = Transition()
    if not is_placeholder(current):
        state["current"] = current
    if not is_placeholder(following):
        state["next"] = following
    return state


def _states(lines: Lines, result: ShowQfpActiveSystemStateResult) -> None:
    if row := lines.take(rf"Platform State: curr=({CELL}) next=({CELL})"):
        result["platform_state"] = _transition(row[1], row[2])
    while row := lines.take(
        rf"HA State: CPP=(\d+) dir=({CELL}) Role: curr=({CELL}) next=({CELL})"
    ):
        entry = HaState(role=_transition(row[3], row[4]))
        if not is_placeholder(row[2]):
            entry["direction"] = row[2]
        add(result.setdefault("ha_state", {}), row[1], entry, row[0])
    if value := lines.value(r"Client State: (.+)"):
        result["client_state"] = value


def _image(lines: Lines, result: ShowQfpActiveSystemStateResult) -> None:
    if value := lines.value(r"Image: (.+)"):
        result["image"] = value
    if row := lines.take(rf"Load Cnt: {NUMBER} Time: (.+)"):
        if row[1]:
            result["load_count"] = int(row[1])
        if not is_placeholder(row[2]):
            result["load_time"] = row[2]
    if value := lines.value(r"Active Threads: (.+)"):
        result["active_threads"] = value
    if value := lines.value(r"Stuck Threads: (.+)"):
        result["stuck_threads"] = value


@register(OS.CISCO_IOSXE, "show platform hardware qfp active system state")
class ShowQfpActiveSystemStateParser(
    BaseParser[
        ShowQfpActiveSystemStateResult, "ShowQfpActiveSystemStateResultWithNulls"
    ]
):
    """Parse QFP system and high availability state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpActiveSystemStateResult:
        """Read QFP system and high availability state."""
        lines = Lines.from_rows(cli_lines(output))
        counts = lines.expect(
            rf"CPP HA client processes registered \({NUMBER} of {NUMBER}\)"
        )
        processes: dict[str, str] = {}
        while row := lines.take(r"(\S+)\s+:\s+(.+)"):
            add(processes, row[1], row[2], row[0])
        result = ShowQfpActiveSystemStateResult(
            **number_fields(counts, "registered", "total"),
            client_processes={
                k: v for k, v in processes.items() if not is_placeholder(v)
            },
        )
        _states(lines, result)
        _image(lines, result)
        if lines.take("Fault Manager Flags:"):
            flags: dict[str, str] = {}
            while lines.rows:
                row = lines.expect(r"(\w+):\s+(.+)")
                add(flags, row[1], row[2], row[0])
            if values := {
                k: {"TRUE": True, "FALSE": False}.get(v, v)
                for k, v in flags.items()
                if not is_placeholder(v)
            }:
                result["fault_manager_flags"] = values
        lines.finish()
        return result
