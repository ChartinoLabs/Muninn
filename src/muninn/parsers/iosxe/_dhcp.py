"""Shared IOS-XE DHCP record and value handling."""

import re
from collections.abc import Collection, Iterable, Iterator

from muninn.parsers.iosxe._columns import is_placeholder

VALUE = r"(?:(?i:not set)|[^\s,]+)"
IPV6 = r"[0-9A-Fa-f]*:[0-9A-Fa-f:.]+"


def cli_lines(output: str, command: str) -> list[str]:
    """Remove a matching command echo and the final IOS-XE prompt only."""
    lines = output.strip().splitlines()
    prompt = r"[\w.-]+[>#]"
    if lines and re.fullmatch(rf"(?:{prompt}\s*)?{command}", lines[0], re.I):
        lines.pop(0)
    if lines and re.fullmatch(prompt, lines[-1].strip()):
        lines.pop()
    # A hard wrap at column 80 can split a long URL, name, or interface.
    joined: list[str] = []
    for line in lines:
        if (
            joined
            and len(joined[-1]) == 80
            and not joined[-1][-1].isspace()
            and re.fullmatch(r"[\w./@%~-]+\)?", line)
        ):
            joined[-1] += line
        else:
            joined.append(line)
    return joined


def missing(value: str) -> bool:
    """Identify empty DHCP fields while retaining states such as Never."""
    return is_placeholder(value) or value.casefold() in {"unknown", "not set"}


def check_new(keys: Collection[str], key: str, line: str) -> None:
    """Reject duplicate entries with their original CLI row."""
    if key in keys:
        raise ValueError(f"Duplicate DHCP entry: {line}")


def blocks(
    lines: Iterable[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split a sequence of DHCP records without losing unexpected rows."""
    current = None
    body: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if match := header.fullmatch(line):
            if current is not None:
                yield current, body
            current, body = match, []
        elif current is None:
            raise ValueError(f"Expected DHCP record header: {line}")
        else:
            body.append(line)
    if current is not None:
        yield current, body


def lifetime(value: str) -> int | str:
    """Preserve symbolic lifetimes such as INFINITY."""
    return int(value) if value.isdecimal() else value


def fields(lines: Iterable[str], labels: dict[str, str]) -> dict[str, str]:
    """Read unique labeled fields, including values containing colons."""
    values = {}
    for line in lines:
        label, sep, value = line.partition(":")
        key = labels.get(label.strip())
        if not sep or key is None:
            raise ValueError(f"Invalid DHCP field: {line}")
        check_new(values, key, line)
        if not missing(value.strip()):
            values[key] = value.strip()
    return values


def seconds(value: str, line: str) -> int | None:
    """Read a database timer with its explicit unit."""
    match = re.fullmatch(r"(.+?)\s+seconds", value)
    if not match:
        raise ValueError(f"Invalid DHCP database timer: {line}")
    return count(match[1], line)


def count(value: str, line: str) -> int | None:
    """Read a counter, distinguishing a placeholder from a malformed row."""
    if missing(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid DHCP counter: {line}")
    return int(value)
