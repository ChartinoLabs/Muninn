"""Shared IOS-XE OSPFv3 section boundaries and field parsing."""

import re
from collections.abc import Callable, Iterator, Mapping
from typing import TypeVar

from muninn.patterns import IPV4_ADDRESS

_HEADER = r"OSPFv3 (?P<pid>\d+) address-family (?P<af>\S+)"
_VRF = r"(?: vrf (?P<vrf>\S+))?"
_ROUTER = rf" \(router-id (?P<router_id>{IPV4_ADDRESS})\)"
FAMILY = re.compile(_HEADER + _ROUTER)
VRF_FAMILY = re.compile(_HEADER + _VRF + _ROUTER)
PROCESS = re.compile(_HEADER + _VRF)
_MISSING = r"(?i:--?|n/a|none|not set|unknown)"
NUMBER = rf"(?:\d+|{_MISSING})"
VALUE = r"(?:(?i:not set)|[^,\s]+)"

_T = TypeVar("_T")


def insert(table: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject a repeated identifier within the current scope."""
    if key in table:
        raise ValueError(f"Duplicate OSPFv3 entry: {line}")
    table[key] = value


def blocks(
    lines: list[str], heading: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split at each heading and require every line to belong to a block."""
    header = None
    body: list[str] = []
    for line in lines:
        if match := heading.fullmatch(line):
            if header:
                yield header, body
            header, body = match, []
        elif header:
            body.append(line)
        else:
            raise ValueError(f"Expected OSPFv3 heading: {line}")
    if header:
        yield header, body


def output_lines(output: str) -> list[str]:
    """Remove an optional command echo and final prompt only at the boundaries."""
    # Long names and prefixes can push the next label onto a continuation line.
    output = re.sub(
        r"(?m)^([ \t]*(?:Neighbor \S+, interface |Interface )?\S+)[ \t]*\r?\n"
        r"[ \t]*(?=is |address |Queue length |Metric )",
        r"\1 ",
        output,
    )
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if lines and re.fullmatch(
        r"(?:\S+[>#]\s*)?show (?:ospfv3(?: .+)?|ipv6 ospf neighbor summary)",
        lines[0],
        re.IGNORECASE,
    ):
        lines.pop(0)
    if lines and re.fullmatch(r"[\w.-]+[>#]", lines[-1]):
        lines.pop()
    return lines


def parse_processes(
    output: str,
    parse_family: Callable[[list[str]], Mapping[str, object]],
    heading: re.Pattern[str] = FAMILY,
) -> dict:
    """Keep unscoped and named VRF families separate within the same process."""
    lines = output_lines(output)
    processes: dict[str, dict] = {}
    for header, body in blocks(lines, heading):
        if not body:
            raise ValueError(f"Missing data for {header[0]}")
        scope = processes.setdefault(header["pid"], {})
        if vrf := header.groupdict().get("vrf"):
            scope = scope.setdefault("vrfs", {}).setdefault(vrf, {})
        entry = {}
        if router_id := header.groupdict().get("router_id"):
            entry["router_id"] = router_id
        entry.update(parse_family(body))
        insert(scope.setdefault("address_families", {}), header["af"], entry, header[0])
    if not processes:
        raise ValueError("No OSPFv3 process found")
    return processes


def reported(value: str | None) -> bool:
    """Check for a missing column or placeholder."""
    return bool(value and not re.fullmatch(_MISSING, value))


def number_or_text(value: str) -> int | str:
    """Keep a textual state when it replaces a numeric value."""
    return int(value) if value.isdecimal() else value


def state(value: str) -> bool | str:
    """Interpret explicit enablement and retain other reported states."""
    return {"enabled": True, "disabled": False}.get(value.lower(), value)


def read_fields(
    line: str,
    entry: dict,
    patterns: tuple[re.Pattern[str], ...],
    *,
    numbers: frozenset[str] = frozenset(),
    states: frozenset[str] = frozenset(),
) -> bool:
    """Read all named groups from one complete line, rejecting duplicate fields."""
    for pattern in patterns:
        if match := pattern.fullmatch(line):
            for name, value in match.groupdict().items():
                if not reported(value):
                    continue
                if name in numbers:
                    value = int(value)
                elif name in states:
                    value = state(value)
                insert(entry, name, value, line)
            return True
    return False
