"""Filtered access and authentication session summaries on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_authentication_sessions import ClientMac
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_filtered_sessions import (
        ShowFilteredSessionsResultWithNulls,
    )

MethodName = Annotated[str, SchemaDoc("Runnable method name.")]

_HEADER = (
    r"Interface\s+(?P<mac>MAC Address|Identifier)\s+Method\s+"
    r"(?P<domain>Domain)\s+(?P<status>Status)\s+(?P<fg>Fg)\s+(?P<id>Session ID)"
)
_ROW = rf"({INTERFACE_NAME})\s*({MAC_ADDRESS}|\(unknown\))(?:\s+.*)?"
_TOKEN = re.compile(rf"{PLACEHOLDER}(?=\s|$)|\S+")


class AuthSessionEntry(TypedDict):
    """Schema for a single authentication session entry."""

    method: NotRequired[str]
    domain: NotRequired[str]
    status: NotRequired[str]
    session_id: NotRequired[str]
    fg: NotRequired[str]


class RunnableMethod(TypedDict):
    """Handle and priority in the runnable methods table."""

    handle: NotRequired[int]
    priority: NotRequired[int]


class ShowFilteredSessionsResult(TypedDict):
    """Schema for 'show authentication sessions' parsed output."""

    sessions: dict[InterfaceName, dict[ClientMac, AuthSessionEntry]]
    session_count: NotRequired[int]
    runnable_methods: NotRequired[dict[MethodName, RunnableMethod]]


def _session_id(cells: list[re.Match[str]], row: str, start: int) -> str | None:
    # Compact output puts the ID in the space normally reserved for flags.
    if cells and re.fullmatch(r"[a-fA-F0-9]{24}", cells[-1][0]):
        return cells.pop()[0]
    if cells and cells[-1].start() >= start:
        if has_value(cells[-1][0]):
            raise ValueError(f"Invalid session ID: {row}")
        cells.pop()
    return None


def _session(row: re.Match[str], header: re.Match[str]) -> AuthSessionEntry:
    """Measure columns from the MAC so long interface names can shift the row."""
    entry: AuthSessionEntry = {}
    cells = list(_TOKEN.finditer(row[0], row.end(2)))
    offset = row.start(2) - header.start("mac")
    if session_id := _session_id(cells, row[0], header.start("id") + offset):
        entry["session_id"] = session_id
    for key, following in (("method", "domain"), ("domain", "status")):
        if cells and cells[0].start() < header.start(following) + offset:
            cell = cells.pop(0)
            offset = max(offset, cell.end() + 1 - header.start(following))
            if has_value(cell[0]) and cell[0] != "NA":
                entry[key] = cell[0]
    if (
        cells
        and cells[-1].start() >= header.start("fg") + offset
        and re.fullmatch(rf"[A-Z]+|{PLACEHOLDER}", cells[-1][0])
    ):
        flag = cells.pop()[0]
        if has_value(flag):
            entry["fg"] = flag
    status = " ".join(cell[0] for cell in cells)
    if has_value(status):
        entry["status"] = status
    return entry


def _runnable_methods(lines: Lines) -> dict[str, RunnableMethod]:
    lines.expect(r"Handle\s+Priority\s+Name")
    methods: dict[str, RunnableMethod] = {}
    while lines.rows:
        row = lines.expect(rf"{NUMBER}\s+{NUMBER}\s+(\S+)")
        method: RunnableMethod = {}
        if row[1]:
            method["handle"] = int(row[1])
        if row[2]:
            method["priority"] = int(row[2])
        add(methods, row[3], method, row[0])
    if not methods:
        raise ValueError("Missing runnable methods")
    return methods


def _read_footer(lines: Lines, result: ShowFilteredSessionsResult) -> None:
    if (count := lines.take(rf"Session count\s*=\s*{NUMBER}")) and count[1]:
        result["session_count"] = int(count[1])
    if lines.take("Key to Session Events Blocked Status Flags:"):
        # The legend describes possible flags, not the flags set on a session.
        while lines.take(r"\w\s+-\s+.+"):
            pass
    if lines.take("Runnable methods list:"):
        result["runnable_methods"] = _runnable_methods(lines)
    lines.finish()


@register(
    OS.CISCO_IOSXE,
    rf"show access-session interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show access-session interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show access-session database interface (?P<interface>{INTERFACE_ARGUMENT}) "
    r"switch (?P<switch>[^\s|]+) R0",
    doc_template="show access-session database "
    "interface <interface> switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) switch (?P<switch>[^\s|]+) R0",
    doc_template="show access-session mac <mac> switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session session-id (?P<session_id>[^\s|]+) switch "
    r"(?P<switch>[^\s|]+) (?P<rp_slot>R\d+)",
    doc_template="show access-session session-id "
    "<session-id> switch <switch> <rp-slot>",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions switch (?P<switch>[^\s|]+) R0",
    doc_template="show authentication sessions switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions session-id (?P<session_id>[^\s|]+) switch "
    r"active R0",
    doc_template="show authentication sessions "
    "session-id <session-id> switch active R0",
)
@register(
    OS.CISCO_IOSXE,
    rf"show authentication sessions interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show authentication sessions interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show authentication sessions interface (?P<interface>{INTERFACE_ARGUMENT}) "
    r"switch (?P<switch>[^\s|]+) R0",
    doc_template="show authentication sessions "
    "interface <interface> switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions database interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) switch (?P<switch>[^\s|]+) R0",
    doc_template="show authentication sessions "
    "database interface <interface> switch <switch> R0",
)
class ShowFilteredSessionsParser(
    BaseParser[ShowFilteredSessionsResult, "ShowFilteredSessionsResultWithNulls"],
):
    """Parser for 'show authentication sessions' and 'show access-session'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFilteredSessionsResult:
        """Parse sessions by interface and client, followed by runnable methods."""
        lines = Lines(
            command_body(output, r"show (?:authentication sessions|access-session) .+")
        )
        selected = lines.take(r"Session id=(\S+)")
        result: ShowFilteredSessionsResult = {"sessions": {}}
        if lines.take("No sessions currently exist") and not lines.rows:
            return result

        header = lines.expect(_HEADER)
        lines.take(r"-{3,}")
        while lines.rows:
            if wrapped := lines.take(INTERFACE_NAME):
                lines.rows.appendleft(f"{wrapped[0]} {lines.expect(r'.+')[0]}")
            if not (row := lines.take(_ROW)):
                break
            entry = _session(row, header)
            if selected and selected[1] != entry.get("session_id", selected[1]):
                raise ValueError(f"Session ID differs from {selected[0]}: {row[0]}")
            interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            clients = result["sessions"].setdefault(interface, {})
            add(clients, row[2], entry, row[0])
        _read_footer(lines, result)
        if not result["sessions"]:
            raise ValueError("No authentication sessions found in output")
        return result
