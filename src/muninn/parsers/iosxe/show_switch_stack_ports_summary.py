"""Parse IOS-XE 'show switch stack-ports summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_switch_stack_ports_summary import (
        ShowSwitchStackPortsSummaryResultWithNulls,
    )

StackPortNumber = Annotated[str, SchemaDoc("Stack port number.")]


class StackPortSummary(TypedDict):
    """Stack port connectivity and state."""

    status: NotRequired[str]
    neighbor: NotRequired[int]
    neighbor_port: NotRequired[int]
    cable_length_cm: NotRequired[int]
    no_cable: NotRequired[bool]
    link_ok: NotRequired[str]
    link_active: NotRequired[str]
    sync_ok: NotRequired[str]
    link_ok_changes: NotRequired[int]
    in_loopback: NotRequired[str]


_ROW = re.compile(
    r"(\d+)/(\d+)\s+(\S+)\s+(\S+)\s+((?>[Nn]o [Cc]able|\S+))"
    r"\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
)


def _summary(match: re.Match[str]) -> StackPortSummary:
    status, peer, length, ok, active, sync, changes, loopback = match.groups()[2:]
    entry = StackPortSummary()
    if not is_placeholder(status):
        entry["status"] = status
    if length.casefold() == "no cable":
        entry["no_cable"] = True
    elif not is_placeholder(length):
        entry["cable_length_cm"] = int(length.removesuffix("cm"))
    if not is_placeholder(ok):
        entry["link_ok"] = ok
    if not is_placeholder(active):
        entry["link_active"] = active
    if not is_placeholder(sync):
        entry["sync_ok"] = sync
    if not is_placeholder(loopback):
        entry["in_loopback"] = loopback
    if not is_placeholder(changes):
        entry["link_ok_changes"] = int(changes)
    _add_neighbor(entry, peer)
    return entry


def _add_neighbor(entry: StackPortSummary, peer: str) -> None:
    if not is_placeholder(peer):
        neighbor, slash, remote_port = peer.partition("/")
        if not neighbor or (slash and not remote_port):
            msg = f"Invalid neighbor: {peer}"
            raise ValueError(msg)
        if not is_placeholder(neighbor):
            entry["neighbor"] = int(neighbor)
        if not is_placeholder(remote_port):
            entry["neighbor_port"] = int(remote_port)


class ShowSwitchStackPortsSummaryResult(TypedDict):
    """Parsed switch stack-ports summary data."""

    switches: dict[SwitchNumber, dict[StackPortNumber, StackPortSummary]]


@register(OS.CISCO_IOSXE, "show switch stack-ports summary")
class ShowSwitchStackPortsSummaryParser(
    BaseParser[
        ShowSwitchStackPortsSummaryResult, "ShowSwitchStackPortsSummaryResultWithNulls"
    ]
):
    """Parse 'show switch stack-ports summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchStackPortsSummaryResult:
        """Extract switch stack-ports summary data."""
        switches: dict[str, dict[str, StackPortSummary]] = {}
        for line in output.splitlines():
            line = line.strip()
            if not re.match(r"\d+/", line):
                continue
            match = _ROW.fullmatch(line)
            if not match:
                msg = f"Invalid stack port summary: {line}"
                raise ValueError(msg)
            switch, port = match[1], match[2]
            ports = switches.setdefault(switch, {})
            if port in ports:
                msg = f"Duplicate stack port: {line}"
                raise ValueError(msg)
            ports[port] = _summary(match)
        if not switches:
            msg = "No stack port summaries found"
            raise ValueError(msg)
        return {"switches": switches}
