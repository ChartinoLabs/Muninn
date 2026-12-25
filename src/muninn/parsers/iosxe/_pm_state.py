"""Port manager state and ordered transition history on IOS-XE."""

import re
from typing import NotRequired, TypedDict

from muninn.parsers.iosxe._security import Lines


class Transition(TypedDict):
    """One event and its destination state."""

    event: str
    state: str


class StateMachine(TypedDict):
    """Port manager state machine and optional event trace."""

    name: str
    port: str
    vlan: NotRequired[str]
    running: str
    state: str
    last_transitions: NotRequired[list[Transition]]


def state_machine(lines: Lines) -> StateMachine:
    """Read a port or virtual port state machine and any repeated events."""
    row = lines.expect(
        r"sm\((\S+) (\d+/\d+)(?:\((\d+)\))?\), running (\S+), state (.+)"
    )
    machine = StateMachine(name=row[1], port=row[2], running=row[4], state=row[5])
    if row[3]:
        machine["vlan"] = row[3]
    if history := lines.take(r"Last transition recorded:\s*(.+)"):
        trace = [history[1]]
        while lines.next_line.startswith("("):
            trace.append(lines.rows.popleft())
        transitions: list[Transition] = []
        for item in re.split(r"\s+(?=\()", " ".join(trace)):
            match = re.fullmatch(r"\(([^()]+)\)->\s+(\S+)", item)
            if not match:
                raise ValueError(f"Invalid transition: {item}")
            transitions.append(Transition(event=match[1], state=match[2]))
        machine["last_transitions"] = transitions
    return machine
