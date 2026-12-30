"""Shared IOS-XE uplink autoconfiguration headings and active tables."""

import re
from typing import NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME
from muninn.schema import AddressFamily
from muninn.utils import canonical_interface_name

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, cli_lines, counter_value, is_placeholder, read_fields
from ._isis import aligned_row
from ._switching_ports import port_lines

Pair = list[int | None]


class ActiveEntry(TypedDict):
    """Active VLAN or port with numeric pairs in the order printed by the CLI."""

    state: NotRequired[int | str]
    l2: NotRequired[str]
    created: NotRequired[bool | str]
    svi: NotRequired[bool | str]
    initialized: NotRequired[bool | str]
    ip_assign: NotRequired[Pair]
    ip_state: NotRequired[Pair]
    route: NotRequired[Pair]
    static: NotRequired[Pair]
    score: NotRequired[Pair]
    allowed: NotRequired[Pair]


class ActivePort(ActiveEntry):
    """Active interface and its UID."""

    uid: NotRequired[str]


class UplinkStatus(TypedDict):
    """Autoconfiguration and optional allow-list settings."""

    uplink_autoconfig: str
    allow_list_enforce: NotRequired[dict[AddressFamily, bool | str]]


def interface(value: str, line: str) -> str:
    """Join the type and number in names like Vlan 1 before expanding them."""
    name = re.sub(r"(?<=[A-Za-z])\s+(?=\d)", "", value)
    if not re.fullmatch(INTERFACE_NAME, name):
        raise ValueError(f"Invalid UAC interface: {line}")
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def flag(value: str) -> bool | str:
    """Read explicit Yes or No flags and preserve other state words."""
    return {"yes": True, "no": False}.get(value.lower(), value)


def status(output: str) -> tuple[str, list[str]]:
    """Read the UAC status preceding each table."""
    lines = cli_lines(output, aligned=True)
    if not lines or not (
        match := re.fullmatch(r"Uplink Autoconfig:\s+(\S+)", lines[0].strip())
    ):
        raise ValueError(f"Expected UAC status: {lines[:1]}")
    return match[1], lines[1:]


def uplink_status(output: str) -> tuple[UplinkStatus, list[str]]:
    """Read the optional enforcement line before the uplink sections."""
    state, lines = status(output)
    lines = [line.strip() for line in port_lines(lines, 0, 12)]
    result = UplinkStatus(uplink_autoconfig=state)
    if lines and (
        match := re.fullmatch(
            r"Uplink Allow-list enforce:\s+IPv4:(\S+)\s+IPv6:(\S+)", lines[0]
        )
    ):
        result["allow_list_enforce"] = {
            family: flag(value)
            for family, value in zip(("IPv4", "IPv6"), match.groups(), strict=True)
            if not is_placeholder(value)
        }
        lines.pop(0)
    return result, lines


def uplink_fields(
    lines: list[str], labels: dict[str, str], counters: set[str]
) -> dict[str, str | int]:
    """Reject repeated labels even when one of the values is blank."""
    seen: set[str] = set()
    for line in lines:
        label = " ".join(line.partition(":")[0].split())
        if label in seen:
            raise ValueError(f"Duplicate uplink field: {line}")
        seen.add(label)
    return read_fields(lines, labels, counters, strict=True)


_PAIR = rf"(?:\(\s*({NUMBER})(?:\s*,\s*|\s+)({NUMBER})\s*\)|{PLACEHOLDER})"
_PAIR_NAMES = ("ip_assign", "ip_state", "route", "static", "score", "allowed")


def _active_row(row: re.Match[str], *, extended: bool) -> ActiveEntry:
    data: dict[str, object] = {}
    for key, value in row.groupdict().items():
        if value is None or is_placeholder(value):
            continue
        if key in {"created", "svi", "initialized"}:
            setting = flag(value)
            if "," in row[0] and isinstance(setting, str):
                raise ValueError(f"Invalid {key} flag: {row[0]}")
            data[key] = setting
        elif key == "state" and value.isdecimal():
            data[key] = int(value)
        else:
            data[key] = value
    pairs = row.groups()[1 + len(row.groupdict()) :]
    names = _PAIR_NAMES if extended else _PAIR_NAMES[:-1]
    for key, first, second in zip(names, pairs[::2], pairs[1::2], strict=True):
        if first and not (is_placeholder(first) and is_placeholder(second)):
            # Preserve positions when only one half of a pair is reported.
            data[key] = [counter_value(first, row[0]), counter_value(second, row[0])]
    return cast(ActiveEntry, data)


def table_match(
    pattern: re.Pattern[str], line: str, starts: list[int]
) -> re.Match[str]:
    """Locate blank cells after a wide or wrapped interface shifts the row."""
    if row := pattern.fullmatch(line.strip()):
        return row
    if not line[starts[1] : starts[1] + 4].isdigit() and (
        name := re.match(rf"{INTERFACE_NAME}(?=\s)", line)
    ):
        extra = name.end() + 1 - starts[1]
        if extra > 0:
            starts = [0, *(pos + extra for pos in starts[1:])]
    if len(line.split()) > 1 and (
        row := pattern.fullmatch(aligned_row(line, pattern, starts))
    ):
        return row
    raise ValueError(f"Invalid UAC row: {line}")


def active_table(lines: list[str], *, ports: bool) -> dict[str, ActiveEntry]:
    """Select the SVI or Initialized layout from the exact column headings."""
    if len(lines) < 2:
        raise ValueError(f"Incomplete UAC table: {lines}")
    prefix = "IfName UID" if ports else "VlanID"
    extended = "Initialized" in lines[0].split()
    column = "Initialized" if extended else "SVI"
    heading = f"{prefix} State L2 Created {column} IPAssign IPState Route Static Score"
    if extended:
        heading += " Allowed"
    if " ".join(lines[0].split()) != heading:
        raise ValueError(f"Unexpected active table heading: {lines[0]}")
    identifier = rf"({INTERFACE_NAME})\s+(?P<uid>{NUMBER})" if ports else r"(\d+)"
    pattern = re.compile(
        rf"{identifier}\s+(?P<state>{CELL})\s+(?P<l2>{CELL})"
        rf"\s+(?P<created>{CELL})\s+(?P<{column.lower()}>{CELL})"
        + (r"\s+" + _PAIR)
        * (6 if extended else 5)
    )
    entries: dict[str, ActiveEntry] = {}
    starts = [m.start() for m in re.finditer(r"\S+", lines[0])]
    if ports and "," not in lines[1]:
        starts[1] -= 1  # Four-digit UIDs begin one space before the label.
    rows = port_lines(lines[1:], 0, starts[1]) if ports else lines[1:]
    for line in rows:
        row = table_match(pattern, line, starts)
        key = interface(row[1], line) if ports else row[1]
        add(entries, key, _active_row(row, extended=extended), line)
    return entries
