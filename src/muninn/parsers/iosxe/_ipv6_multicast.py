"""Common IOS-XE IPv6 multicast table and value handling."""

import re
from collections.abc import Iterator

from muninn.os import OS
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.utils import canonical_interface_name

ADDRESS = r"[\da-fA-F]*:[\da-fA-F:.]+"


def absent(value: str) -> bool:
    """Recognize placeholders while keeping explicit timer states like never."""
    return missing(value) or value.casefold() in {"--", "unknown"}


def interface(name: str, line: str) -> str:
    """Validate a port before canonicalization, which accepts arbitrary text."""
    if not INTERFACE_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid multicast port: {line}")
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def _lines(output: str) -> list[str]:
    """Keep column spacing and remove prompts only at the session boundaries."""
    lines = [line.rstrip() for line in output.expandtabs().splitlines() if line.strip()]
    if lines and re.match(r"\s*(?:[\w.-]+[#>]\s*)?show\s+ipv6?\s", lines[0], re.I):
        lines.pop(0)
    if lines and re.fullmatch(r"\s*[\w.-]+[#>]", lines[-1]):
        lines.pop()
    return lines


def _body(lines: list[str], headers: tuple[str, ...]) -> list[str]:
    for heading in headers:
        if not lines or " ".join(lines[0].split()) != heading:
            raise ValueError(f"Expected {heading}, got {lines[:1]}")
        lines.pop(0)
    if headers and lines and SEPARATOR_DASH_SPACE_RE.fullmatch(lines[0]):
        lines.pop(0)
    if not lines:
        raise ValueError("No IPv6 multicast data found")
    return lines


def rows(output: str, *headers: str, aligned: bool = False) -> list[str]:
    """Check each heading and optionally retain spacing for nested tables."""
    lines = _body(_lines(output), headers)
    return lines if aligned else [" ".join(line.split()) for line in lines]


def _columns(line: str, start: int, offsets: list[int]) -> str:
    """Mark blank cells before collapsing whitespace, allowing column overflow."""
    values: list[str] = []
    shift = max(0, start + 1 - offsets[0])
    if start >= offsets[0] and len(line[start:].split()) >= len(offsets):
        return " ".join(line[start:].split())
    for token in re.compile(r"(?i:not set)\b|\S+").finditer(line, start):
        # Some IOS-XE headings are one space to the right of the values.
        while len(values) + 1 < len(offsets) and (
            token.start() >= offsets[len(values) + 1] + shift - 1
        ):
            values.append("-")
        values.append("-" if absent(token[0]) else token[0])
        if len(values) < len(offsets):
            shift = max(shift, token.end() + 1 - offsets[len(values)])
    return " ".join(values + ["-"] * (len(offsets) - len(values)))


def table_rows(
    output: str, *headers: str, key: str, columns: tuple[str, ...]
) -> Iterator[str]:
    """Read columns after the row identifier, including aligned continuations."""
    lines = _lines(output)
    headings = lines[: len(headers)]
    body = iter(_body(lines, headers))
    header = next(h for h in headings if columns[0] in h)
    offsets = [header.index(label) for label in columns]
    pattern = re.compile(rf"\s*({key})(?=\s|$)")
    for line in body:
        match = pattern.match(line)
        if not match:
            # Labeled PIM details and invalid rows go to the caller unchanged.
            yield " ".join(line.split())
            continue
        name = " ".join(match[1].split())
        start = match.end()
        if start == len(line):
            tail = next(body, "")
            if len(tail) - len(tail.lstrip()) < offsets[0] - 1:
                raise ValueError(f"Invalid wrapped row: {line} {tail}")
            line, start = tail, 0
        yield name + " " + _columns(line, start, offsets)


def fields(match: re.Match[str], *numbers: str) -> dict[str, object]:
    """Collect printed columns, checking numeric values against the whole row."""
    result: dict[str, object] = {}
    for name, value in match.groupdict().items():
        if value is None or absent(value):
            continue
        if name in {"incoming_interface", "rpf_interface"}:
            result[name] = interface(value, match.string)
        elif name in numbers:
            if not value.isdecimal():
                raise ValueError(f"Invalid {name}: {match.string}")
            result[name] = int(value)
        elif (
            name
            in {
                "holdtime",
                "hello_interval",
                "last_listener_query_interval",
                "max_response_time",
            }
            and value.isdecimal()
        ):
            result[name] = int(value)
        else:
            result[name] = value
    return result


def add_fields(
    entry: dict[str, object],
    line: str,
    patterns: tuple[re.Pattern[str], ...],
    *numbers: str,
) -> None:
    """Read one labeled detail line without overwriting earlier values."""
    normalized = re.sub(r"(?i)\bnot set\b", "-", line)
    for pattern in patterns:
        if match := pattern.fullmatch(normalized):
            if entry.keys() & match.groupdict().keys():
                raise ValueError(f"Duplicate IPv6 multicast detail: {line}")
            entry.update(fields(match, *numbers))
            return
    raise ValueError(f"Invalid IPv6 multicast detail: {line}")
