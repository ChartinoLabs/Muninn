"""Shared IOS and IOS-XE CEF table, label, and adjacency rows."""

import re
from collections import deque
from typing import Annotated, NotRequired, TypedDict

from muninn.os import OS
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

from ._dhcp import IPV6
from ._mpls import NUMBER, has_value
from ._security import IP_ADDRESS, Lines

LOOKUP = rf"{IPV4_ADDRESS}(?:/\d{{1,2}})?"
IPV6_LOOKUP = rf"{IPV6}(?:/\d{{1,3}})?"
LABEL_INFO = r"(\S+) local label info: ([^/]+)/(\S+) \[(\S+)\]"
ADJACENCY = (
    rf"(\S+) (\S+) out of ({INTERFACE_NAME})"
    rf"(?:, addr ({IP_ADDRESS}))?(?: ([\da-fA-F]+))?"
)
REPAIR = rf"repair: (\S+) ({IPV4_ADDRESS}) ({INTERFACE_NAME})(?: \((\S+)\))?"
LabelType = Annotated[str, SchemaDoc("CEF local label type, such as dflt or sr.")]


class CefTable(TypedDict):
    """CEF table counters."""

    prefixes: NotRequired[int]
    forwarding: NotRequired[int]
    non_forwarding: NotRequired[int]
    table_id: NotRequired[str]
    epoch: NotRequired[int]
    epoch_entries: NotRequired[int]


class LocalLabel(TypedDict):
    """Label scope, value, and flags."""

    scope: str
    label: NotRequired[str]
    flags: NotRequired[str]


class Adjacency(TypedDict):
    """Adjacency or midchain on an outgoing interface."""

    protocol: str
    type: str
    interface: str
    address: NotRequired[str]
    pointer: NotRequired[str]


class RepairPath(TypedDict):
    """Alternate next hop for a CEF path."""

    type: str
    next_hop: str
    interface: str
    path_id: NotRequired[str]


class InterfaceSource(TypedDict):
    """Interface supplying a CEF prefix."""

    interface: str
    flags: NotRequired[list[str]]
    flags3: NotRequired[list[str]]


class Dependents(TypedDict):
    """Covered dependent prefix counts."""

    count: int
    need_deagg: NotRequired[int]
    notify_cover_updated: NotRequired[int]
    notify_cover_spupdated: NotRequired[int]


def interface(name: str) -> str:
    """Expand IOS and IOS-XE abbreviations."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


class CefLines(Lines):
    """Preserve indentation for nested CEF paths with identical row formats."""

    def __init__(self, output: str) -> None:
        command = (
            rf"sh(?:ow)? ip(?:v6)? cef (?:(?:vrf \S+ )?(?:{LOOKUP}|{IPV6_LOOKUP}) )?"
            r"(?:det(?:ail)?|internal)"
        )
        body = command_body(output, command)
        self.rows = deque(line.rstrip() for line in body.splitlines() if line.strip())
        self.take(r"Load for five secs: .+")
        self.take(r"Time source is .+")

    @property
    def next_line(self) -> str:
        """Match rows without their leading spaces."""
        return super().next_line.lstrip()

    def take_block(self, heading: str) -> Lines | None:
        """Read only the rows indented below an optional heading."""
        indent = len(super().next_line) - len(self.next_line)
        if not self.take(heading):
            return None
        block = []
        while self.rows and len(super().next_line) - len(self.next_line) > indent:
            block.append(self.rows.popleft())
        return Lines("\n".join(block))


def table_counts(lines: Lines, table: CefTable) -> None:
    """Read prefix counts ahead of any default network."""
    if row := lines.take(rf"{NUMBER} prefixes \({NUMBER}/{NUMBER} fwd/non-fwd\)"):
        if row[1]:
            table["prefixes"] = int(row[1])
        if row[2]:
            table["forwarding"] = int(row[2])
        if row[3]:
            table["non_forwarding"] = int(row[3])


def table_epoch(lines: Lines, table: CefTable) -> None:
    """Read a table ID and database epoch."""
    if table_id := lines.value(r"Table id (\S+)"):
        table["table_id"] = table_id
    if row := lines.take(
        rf"Database epoch:\s+{NUMBER} \({NUMBER} entries at this epoch\)"
    ):
        if row[1]:
            table["epoch"] = int(row[1])
        if row[2]:
            table["epoch_entries"] = int(row[2])


def flags(text: str) -> list[str]:
    """Split bracketed or plain comma-separated flags."""
    return [
        item.strip() for item in text.strip("[]").split(",") if has_value(item.strip())
    ]


def local_labels(lines: Lines) -> dict[str, LocalLabel]:
    """Collect each reported label type once."""
    labels: dict[str, LocalLabel] = {}
    while row := lines.take(LABEL_INFO):
        if row[1] in labels:
            raise ValueError(f"Duplicate local label: {row[0]}")
        label: LocalLabel = {"scope": row[2]}
        if has_value(row[3]):
            label["label"] = row[3]
        if has_value(row[4]):
            label["flags"] = row[4]
        labels[row[1]] = label
    return labels


def adjacency(row: re.Match[str]) -> Adjacency:
    """Extract a forwarding adjacency."""
    result: Adjacency = {
        "protocol": row[1],
        "type": row[2],
        "interface": interface(row[3]),
    }
    if row[4]:
        result["address"] = row[4]
    if row[5]:
        result["pointer"] = row[5]
    return result


def repair(row: re.Match[str]) -> RepairPath:
    """Read a repair and its optional path reference."""
    path: RepairPath = {
        "type": row[1],
        "next_hop": row[2],
        "interface": interface(row[3]),
    }
    if row[4]:
        path["path_id"] = row[4]
    return path


def interface_source(lines: Lines) -> InterfaceSource | None:
    """Read an interface source and its flags."""
    row = lines.take(
        rf"Interface source: ({INTERFACE_NAME})(?: flags: (.+?))?(?: flags3: (.+))?"
    )
    if not row:
        return None
    result: InterfaceSource = {"interface": interface(row[1])}
    if row[2] and has_value(row[2]):
        result["flags"] = flags(row[2])
    if row[3] and has_value(row[3]):
        result["flags3"] = flags(row[3])
    return result


def dependents(lines: Lines) -> Dependents | None:
    """Read the dependent count and optional breakdown."""
    if not (row := lines.take(r"Covered dependent prefixes: (\d+)")):
        return None
    result: Dependents = {"count": int(row[1])}
    if (count := lines.number(r"need deagg: (.+)")) is not None:
        result["need_deagg"] = count
    if (count := lines.number(r"notify cover updated: (.+)")) is not None:
        result["notify_cover_updated"] = count
    if (count := lines.number(r"notify cover spupdated: (.+)")) is not None:
        result["notify_cover_spupdated"] = count
    return result
