"""Parse IOS-XE CPP system state."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_system_state import (
        ShowPlatformHardwareCppActiveSystemStateResultWithNulls,
    )

ProcessName = Annotated[str, SchemaDoc("CPP HA client process name.")]
FlagName = Annotated[str, SchemaDoc("Fault manager flag name.")]


class StateTransition(TypedDict):
    """Current and next state."""

    current: NotRequired[str]
    next: NotRequired[str]


class HaState(TypedDict):
    """High availability direction and role."""

    cpp: NotRequired[str]
    direction: NotRequired[str]
    role: StateTransition


class ShowPlatformHardwareCppActiveSystemStateResult(TypedDict):
    """CPP HA clients, state, image, and fault manager flags."""

    registered: NotRequired[int]
    total: NotRequired[int]
    processes: dict[ProcessName, str]
    platform_state: NotRequired[StateTransition]
    ha_state: NotRequired[HaState]
    client_state: NotRequired[str]
    image: NotRequired[str]
    load_count: NotRequired[int]
    load_time: NotRequired[str]
    active_threads: NotRequired[str]
    fault_manager_flags: NotRequired[dict[FlagName, bool | str]]


def _transition(current: str, following: str) -> StateTransition:
    state = StateTransition()
    if not is_placeholder(current):
        state["current"] = current
    if not is_placeholder(following):
        state["next"] = following
    return state


def _state_line(
    result: ShowPlatformHardwareCppActiveSystemStateResult, line: str
) -> None:
    fields = cast(dict[str, object], result)
    if match := re.fullmatch(rf"Platform State: curr=({CELL}) next=({CELL})", line):
        add(fields, "platform_state", _transition(match[1], match[2]), line)
    elif match := re.fullmatch(
        rf"HA State: CPP=({CELL}) dir=({CELL}) Role: curr=({CELL}) next=({CELL})", line
    ):
        ha = HaState(role=_transition(match[3], match[4]))
        if not is_placeholder(match[1]):
            ha["cpp"] = match[1]
        if not is_placeholder(match[2]):
            ha["direction"] = match[2]
        add(fields, "ha_state", ha, line)
    elif match := re.fullmatch(rf"Load Cnt: ({CELL}) Time: (.+)", line):
        if (count := counter_value(match[1], line)) is not None:
            add(fields, "load_count", count, line)
        if not is_placeholder(match[2]):
            add(fields, "load_time", match[2], line)
    elif match := re.fullmatch(r"(Client State|Image|Active Threads):\s*(.+)", line):
        if not is_placeholder(match[2]):
            add(fields, match[1].lower().replace(" ", "_"), match[2], line)
    else:
        raise ValueError(f"Invalid CPP state: {line}")


def _clients(lines: list[str]) -> ShowPlatformHardwareCppActiveSystemStateResult:
    header = rf"CPP HA client processes registered \(({CELL}) of ({CELL})\)"
    if not lines or not (match := re.fullmatch(header, lines[0].strip())):
        raise ValueError(f"Expected CPP client count: {lines[:1]}")
    result = ShowPlatformHardwareCppActiveSystemStateResult(processes={})
    if (registered := counter_value(match[1], lines[0])) is not None:
        result["registered"] = registered
    if (total := counter_value(match[2], lines[0])) is not None:
        result["total"] = total
    return result


@register(OS.CISCO_IOSXE, "show platform hardware cpp active system state")
class ShowPlatformHardwareCppActiveSystemStateParser(
    BaseParser[
        ShowPlatformHardwareCppActiveSystemStateResult,
        "ShowPlatformHardwareCppActiveSystemStateResultWithNulls",
    ]
):
    """Parse CPP system state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareCppActiveSystemStateResult:
        """Read CPP system state."""
        lines = cli_lines(output, aligned=True)
        result = _clients(lines)
        for raw in lines[1:]:
            line = raw.strip()
            if line == "Fault Manager Flags:":
                if "fault_manager_flags" in result:
                    raise ValueError(f"Duplicate heading: {line}")
                result["fault_manager_flags"] = {}
            elif (
                not line.startswith("Image:")
                and raw[0].isspace()
                and (pair := re.fullmatch(r"(\S+?)\s*:\s*(.+)", line))
            ):
                if is_placeholder(pair[2]):
                    continue
                if "fault_manager_flags" in result:
                    value = {"TRUE": True, "FALSE": False}.get(pair[2], pair[2])
                    add(result["fault_manager_flags"], pair[1], value, line)
                else:
                    add(result["processes"], pair[1], pair[2], line)
            else:
                _state_line(result, line)
        return result
