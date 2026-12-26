"""Consume ordered IOS-XR sections with optional command echo and timestamp."""

import re
from collections.abc import Iterator, Mapping
from typing import cast


def without_prompt(output: str) -> str:
    """Only a final standalone prompt can terminate a table."""
    return re.sub(r"(?m)^[ \t]*\S+#\s*\Z", "", output)


class Lines:
    """Read nonblank lines, leaving the next section heading for its caller."""

    def __init__(self, output: str) -> None:
        """Strip the CLI preamble once, before reading data."""
        self._lines = (
            (raw.strip(), len(raw) - len(raw.lstrip()))
            for raw in output.splitlines()
            if raw.strip()
        )
        self.line, self.indent = next(self._lines, ("", 0))
        self.take(r"(?:.*#\s*)?sh(?:ow)? .+")
        self.take(
            r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) \w+\s+\d+ \d+:\d+:\d+\.\d+(?: \w+)?"
        )

    def take(self, pattern: str) -> re.Match[str] | None:
        """Advance only when the entire line matches."""
        match = re.fullmatch(pattern, self.line)
        if match:
            self.line, self.indent = next(self._lines, ("", 0))
        return match

    def require(self, pattern: str) -> re.Match[str]:
        """Read a required row or report the offending line."""
        if match := self.take(pattern):
            return match
        raise ValueError(self.line or f"Missing row matching {pattern}")


def check_new(entries: Mapping[str, object], key: str, line: str) -> None:
    """Reject repeated identifiers in the current scope."""
    if key in entries:
        raise ValueError(f"Duplicate {key} in {line}")


def placeholder(value: str) -> bool:
    """Identify absent values in IOS-XR data columns."""
    return value.lower() in {"none", "not set", "-", "--", "n/a", "unknown"}


def fields(target: object, line: str, patterns: tuple[str, ...]) -> bool:
    """Store a complete labelled row. Only groups prefixed with n_ are numeric."""
    values = cast(dict[str, object], target)
    for pattern in patterns:
        if match := re.fullmatch(pattern, line):
            for name, value in match.groupdict().items():
                if not value or placeholder(value):
                    continue
                key = name.removeprefix("n_")
                check_new(values, key, line)
                if name.startswith("n_") and not value.isdecimal():
                    raise ValueError(line)
                values[key] = int(value) if name.startswith("n_") else value
            return True
    return False


def aligned_cells(row: str, *starts: int) -> list[str]:
    """Keep blank cells in a fixed-width row. The first column starts at zero."""
    return [
        row[a:b].strip() for a, b in zip((0, *starts), (*starts, None), strict=True)
    ]


def interface_cells(row: str, width: int, *starts: int) -> Iterator[list[str]]:
    """Allow for an interface that extends beyond its allotted width."""
    yield aligned_cells(row, width, *starts)
    shift = len(row.split(maxsplit=1)[0]) + 1 - width
    if shift > 0:
        yield aligned_cells(row, width + shift, *(start + shift for start in starts))


def wrapped_row(lines: Lines, name: str, width: int) -> str:
    """Keep the column positions when a long first column wraps."""
    row = lines.require(r".+")[0]
    if lines.indent and re.fullmatch(name, row):
        gap = max(1, width - len(row)) + max(0, lines.indent - width)
        row += " " * gap + lines.require(r".+")[0]
    return row
