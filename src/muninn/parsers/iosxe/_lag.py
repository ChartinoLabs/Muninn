"""Shared IOS-XE LACP, PAgP, and EtherChannel table readers."""

import re
from collections.abc import Callable
from typing import Annotated, TypedDict, TypeVar, cast

from muninn.os import OS
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.patterns import (
    INTERFACE_NAME,
    INTERFACE_NAME_RE,
    MAC_ADDRESS,
    SEPARATOR_DASH_RE,
)
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

ChannelGroup = Annotated[str, SchemaDoc("EtherChannel group number.")]
T = TypeVar("T")


def interface(name: str) -> str:
    """Expand an IOS-XE interface name."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def present(value: str) -> bool:
    """Omit absent values, including null port-channel references."""
    return not is_placeholder(value) and value.casefold() not in {
        "unknown",
        "not set",
        "null",
    }


_LABEL = re.compile(
    r"System ID|Port Number|Port Priority|Oper Key|Port State|"
    r"Dev(?:ice)? ID|Err Pkts|EC state|No of bits|\S+"
)


def cells(line: str, header: str) -> list[str]:
    """Use column positions on sparse rows, including blank flags and timers."""
    # A PAgP partner name can run right up to the MAC address.
    if "Device ID" in header:
        line = re.sub(rf"(?<=\S)({MAC_ADDRESS})(?=\s)", r" \1", line, count=1)
    pattern = r"(?i:not set)\b|\S+"
    if "Timers" in header:
        # Keep the space in a flag combination like 'S C'.
        pattern = r"[A-Za-z] [A-Za-z](?=  )|" + pattern
    tokens = list(re.finditer(pattern, line))
    starts = [m.start() for m in _LABEL.finditer(header)]
    values = [m[0] for m in tokens]
    if not starts or len(tokens) >= len(starts):
        return values
    if len(tokens) < 2 or (len(tokens) == 2 and len(starts) > 4):
        raise ValueError(f"Invalid table row: {line}")
    # A long interface pushes the rest of the row past the printed headings.
    if header.startswith("Port ") and tokens[0].end() >= starts[1]:
        shift = tokens[1].start() - starts[1]
        starts = [0, *(pos + shift for pos in starts[1:])]
    aligned = [""] * len(starts)
    for token, value in zip(tokens, values, strict=True):
        index = min(range(len(starts)), key=lambda i: abs(starts[i] - token.start()))
        if aligned[index]:
            raise ValueError(f"Invalid table row: {line}")
        aligned[index] = value
    return aligned


def seconds(value: str) -> int | str:
    """Keep a textual age such as never, or read an interval in seconds."""
    if match := re.fullmatch(r"(\d+)s", value):
        return int(match[1])
    if value.isalpha():
        return value
    raise ValueError(f"Invalid interval: {value}")


def columns(
    line: str, values: list[str], fields: dict[str, Callable[[str], object]]
) -> dict[str, object]:
    """Read a complete set of columns and preserve the row in conversion errors."""
    try:
        return {
            key: convert(value)
            for (key, convert), value in zip(fields.items(), values, strict=True)
            if present(value.removesuffix("s") if convert is seconds else value)
        }
    except ValueError as exc:
        raise ValueError(f"Invalid row: {line}") from exc


class LacpLocal(TypedDict, total=False):
    """Local LACP information for one port."""

    flags: str
    state: str
    priority: int
    admin_key: str
    oper_key: str
    port_number: str
    port_state: str


LOCAL_HEADERS = {
    "LACP port Admin Oper Port Port",
    "Port Flags State Priority Key Key Number State",
}


def local_info(line: str, header: str) -> LacpLocal:
    """Read local information in a group or individual port report."""
    return cast(
        LacpLocal,
        columns(
            line,
            cells(line, header)[1:],
            {
                "flags": str,
                "state": str,
                "priority": int,
                "admin_key": str,
                "oper_key": str,
                "port_number": str,
                "port_state": str,
            },
        ),
    )


def _wrapped(previous: str, line: str) -> bool:
    if INTERFACE_NAME_RE.fullmatch(previous) and (
        line[0].isspace() or not INTERFACE_NAME_RE.fullmatch(line.split()[0])
    ):
        return True
    return bool(
        re.fullmatch(rf"{INTERFACE_NAME}\s+\S+", previous)
        and re.match(rf"\s*{MAC_ADDRESS}\s", line)
    )


_LEGENDS = {
    "Flags: S - Device is requesting Slow LACPDUs",
    "F - Device is requesting Fast LACPDUs",
    "A - Device is in Active mode P - Device is in Passive mode",
    "Flags: S - Device is sending Slow LACPDUs F - Device is sending fast LACPDUs.",
    "A - Device is in active mode. P - Device is in passive mode.",
    "Flags: S - Device is sending Slow hello. C - Device is in Consistent state.",
    "A - Device is in Auto mode. P - Device learns on physical port.",
    "A - Device is in Auto mode. d - PAgP is down",
    "Timers: H - Hello timer is running. Q - Quit timer is running.",
    "S - Switching timer is running. I - Interface timer is running.",
}


def lag_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Strip command echoes, prompts, and the flag and timer legends."""
    rows: list[str] = []
    for line in cli_lines(output, aligned=True):
        # A long port or partner name may push the remaining columns to a new line.
        if rows and _wrapped(rows[-1], line):
            rows[-1] += " " + line.lstrip()
        else:
            # Keep the initial padding of port-load rows with a blank index.
            keep = aligned or line.lstrip()[0].isdigit()
            rows.append(line if keep else line.lstrip())
    return [
        line
        for line in rows
        if not SEPARATOR_DASH_RE.fullmatch(line.strip())
        and " ".join(line.split()) not in _LEGENDS
    ]


def split_port(line: str, header: str) -> str:
    """Recover the separator when a port fills the first column."""
    if header.startswith("Port ") and (second := re.search(r"\s+\S", header)):
        end = second.end() - 1
        if INTERFACE_NAME_RE.fullmatch(line[:end]) and re.match(
            r"[A-Za-z]", line[end:]
        ):
            return line[:end] + " " + line[end:]
    return line


def group_table(
    output: str, heading: str, headers: set[str], read: Callable[[str, str], T]
) -> dict[str, dict[str, T]]:
    """Key each group table by group number and canonical port name."""
    groups: dict[str, dict[str, T]] = {}
    ports = None
    header = ""
    for line in lag_lines(output):
        if " ".join(line.split()) in headers:
            if line.startswith("Port "):
                header = line
                if ports:
                    ports = None
            continue
        line = split_port(line, header)
        if match := re.fullmatch(heading, line):
            ports = {}
            add(groups, match[1], ports, line)
        elif ports is not None and INTERFACE_NAME_RE.fullmatch(line.split()[0]):
            add(ports, interface(line.split()[0]), read(line, header), line)
        else:
            raise ValueError(f"Unexpected channel group row: {line}")
    if not groups or not all(groups.values()):
        raise ValueError("Missing channel group ports")
    return groups
