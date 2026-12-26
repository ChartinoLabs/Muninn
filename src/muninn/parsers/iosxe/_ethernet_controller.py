"""Read the common headers, counter rows and footers of Ethernet diagnostics."""

from typing import NotRequired, TypedDict

from muninn.os import OS
from muninn.parsers.iosxe._fields import cli_lines, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.utils import canonical_interface_name


class Diagnostic(TypedDict):
    """Command and result for a port diagnostic."""

    port: int
    slot: NotRequired[int]
    command: str
    rc: str
    reason: str


def diagnostic(line: str) -> Diagnostic:
    """Read the port command, retaining its arguments in printed order."""
    row = Lines(line).expect(
        r"Port = (\d+)(?: Slot = (\d+))? cmd = \((.+)\) rc = (\S+) "
        r"(?:rsn|reason) = (.+)"
    )
    result = Diagnostic(port=int(row[1]), command=row[3], rc=row[4], reason=row[5])
    if row[2]:
        result["slot"] = int(row[2])
    return result


def controller_lines(output: str) -> tuple[str, int, Lines]:
    """Extract the interface and if_id preceding the report."""
    lines = Lines("\n".join(cli_lines(output)))
    header = lines.client(rf"({INTERFACE_NAME})\s+\(if_id:\s*(\d+)\)")
    if not header:
        raise ValueError(f"Invalid Ethernet controller header: {lines.next_line}")
    lines.expect("-+")
    return canonical_interface_name(header[1], os=OS.CISCO_IOSXE), int(header[2]), lines


def preemption_lines(output: str, title: str) -> tuple[str, Lines]:
    """Read a preemption report header."""
    lines = Lines("\n".join(cli_lines(output)))
    interface = lines.expect(INTERFACE_NAME)[0]
    lines.expect("-+")
    lines.expect(title)
    return canonical_interface_name(interface, os=OS.CISCO_IOSXE), lines


def bracket_fields(lines: Lines, labels: dict[str, str]) -> dict[str, int | str]:
    """Read labeled port settings and counters in square brackets."""
    fields: dict[str, int | str] = {}
    seen = set()
    while lines.rows:
        row = lines.expect(r"(.+?)\s*\.{2,}\s*\[([^\]]*)\]")
        key = labels.get(row[1])
        if not key or key in seen:
            raise ValueError(f"Unknown or repeated field: {row[0]}")
        seen.add(key)
        value = row[2].strip()
        if value == "NA" or is_placeholder(value):
            continue
        if key == "context_name":
            fields[key] = canonical_interface_name(value, os=OS.CISCO_IOSXE)
        elif value.isdecimal():
            fields[key] = int(value)
        elif key in {
            "admin_link_state",
            "poll_link_status",
            "duplex",
            "flowcontrol",
            "fec_mode",
            "speed",
            "default_speed",
            "max_speed",
        }:
            fields[key] = value
        else:
            raise ValueError(f"Invalid numeric field: {row[0]}")
    if not fields:
        raise ValueError("Missing controller fields")
    return fields
