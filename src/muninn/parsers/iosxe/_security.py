"""Read ordered sections in IOS-XE security reports."""

import re
from collections import deque
from typing import Annotated, TypeVar

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME_RE, IPV4_ADDRESS
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

ClientMac = Annotated[str, SchemaDoc("Client MAC address.")]
_Entry = TypeVar("_Entry")


def is_reported(value: str) -> bool:
    """Exclude empty security report fields."""
    return value.casefold() not in {
        "",
        "-",
        "--",
        "none",
        "not set",
        "not applicable",
        "n/a",
        "unknown",
    }


def seconds(value: str) -> int | str:
    """Read a duration with an s suffix, preserving text such as never."""
    match = re.fullmatch(r"(\d+)s", value)
    return int(match[1]) if match else value


def add_client(
    sessions: dict[str, dict[str, _Entry]],
    row: re.Match[str],
    entry: _Entry,
) -> None:
    """Index a session row by its first two columns, interface and MAC."""
    interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
    clients = sessions.setdefault(interface, {})
    if row[2] in clients:
        raise ValueError(f"Duplicate client: {row[0]}")
    clients[row[2]] = entry


def report_rows(output: str, command: str) -> deque[str]:
    """Keep column spacing and remove only the command echo and closing prompt."""
    rows = deque(line for line in output.splitlines() if line.strip())
    prompt = r"[\w.-]+[#>]"
    if rows and re.fullmatch(rf"(?:{prompt}\s*)?{command}", rows[0].strip(), re.I):
        rows.popleft()
    if rows and re.fullmatch(prompt, rows[-1].strip()):
        rows.pop()
    if not rows:
        raise ValueError("Missing report after command echo")
    return rows


IP_ADDRESS = rf"(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+)"

PLACEHOLDER = r"(?i:--?|none|not set|not applicable|n/a|unknown)"
NUMBER = rf"(?:(\d+)|{PLACEHOLDER})"


def has_value(text: str) -> bool:
    """Identify reported values in security tables and labeled fields."""
    return bool(text) and not re.fullmatch(PLACEHOLDER, text)


def table_fields(row: str, header: str) -> list[str]:
    """Use header positions to identify blanks in a short table row."""
    tokens = list(re.finditer(r"(?i:not (?:set|applicable)\b)|\S+", row))
    starts = [m.start() for m in re.finditer(r"\S+", header)]
    if len(tokens) == len(starts):
        return [token[0] for token in tokens]
    values = [""] * len(starts)
    for token in tokens:
        index = min(range(len(starts)), key=lambda i: abs(starts[i] - token.start()))
        if values[index]:
            raise ValueError(f"Misaligned table row: {row}")
        values[index] = token[0]
    return values


# Keep multiword placeholders together when scanning table cells.
CELL = re.compile(r"(?i:not (?:set|applicable)\b)|\S+")


def is_unset(value: str) -> bool:
    """Recognize no-value markers in security report fields and table columns."""
    return value.casefold() in {
        "-",
        "--",
        "none",
        "not set",
        "not applicable",
        "n/a",
        "unknown",
    }


def counters(row: str, **values: str) -> dict[str, int]:
    """Read numeric fields independently when a row contains placeholders."""
    result = {}
    for name, value in values.items():
        if is_unset(value):
            continue
        if not value.isdecimal():
            raise ValueError(f"Expected a number: {row}")
        result[name] = int(value)
    return result


class Lines:
    """Consume nonblank lines, reporting the first unexpected row."""

    def __init__(self, output: str, command: str | None = None) -> None:
        rows = report_rows(output, command) if command else output.splitlines()
        self.rows = deque(line.strip() for line in rows if line.strip())

    def client(self, pattern: str) -> re.Match[str] | None:
        """A long interface can occupy its own line before the remaining columns."""
        if len(self.rows) > 1 and INTERFACE_NAME_RE.fullmatch(self.next_line):
            match = re.fullmatch(pattern, f"{self.next_line} {self.rows[1]}")
            if match:
                self.rows.popleft()
                self.rows.popleft()
                return match
        return self.take(pattern)

    @classmethod
    def cts(cls, output: str, command: str) -> "Lines":
        """Remove a CTS command echo and final prompt only at the boundaries."""
        lines = cls(output)
        lines.take(rf"(?i)(?:\S+[#>]\s*)?{command}")
        if lines.rows and re.fullmatch(r"\S+[#>]", lines.rows[-1]):
            lines.rows.pop()
        return lines

    @property
    def next_line(self) -> str:
        return self.rows[0] if self.rows else ""

    def take(self, pattern: str) -> re.Match[str] | None:
        """Consume an optional row only if it matches in full."""
        match = re.fullmatch(pattern, self.next_line)
        if match:
            self.rows.popleft()
        return match

    def expect(self, pattern: str) -> re.Match[str]:
        """Read one required row."""
        match = self.take(pattern)
        if not match:
            raise ValueError(
                f"Expected {pattern}, got: {self.next_line or 'end of output'}"
            )
        return match

    def value(self, pattern: str) -> str | None:
        """Read an optional field, treating no-value markers as absent."""
        match = self.take(pattern)
        if match and has_value(match[1]):
            return match[1]
        return None

    def number(self, pattern: str) -> int | None:
        """Check a reported count after omitting no-value markers."""
        row = self.next_line
        value = self.value(pattern)
        if value is None:
            return None
        if not value.isdecimal():
            raise ValueError(f"Expected a number: {row}")
        return int(value)

    def counts(self, pattern: str) -> dict[str, int]:
        """Read labeled counters and reject repeated labels even for blanks."""
        counts: dict[str, int] = {}
        seen: set[str] = set()
        while row := self.take(pattern + NUMBER):
            if row[1] in seen:
                raise ValueError(f"Duplicate CTS counter: {row[0]}")
            seen.add(row[1])
            if row[2]:
                counts[row[1]] = int(row[2])
        return counts

    def comma_list(self, first: str) -> str:
        """Join only continuations signaled by a trailing comma."""
        while first.endswith(","):
            first += " " + self.expect(r"[^:]+")[0]
        return first

    @classmethod
    def from_rows(cls, rows: list[str]) -> "Lines":
        """Preserve column positions in preprocessed CLI rows."""
        lines = cls("")
        lines.rows.extend(rows)
        return lines

    def finish(self) -> None:
        if self.rows:
            raise ValueError(f"Unexpected row: {self.next_line}")


def system_totals(lines: Lines) -> tuple[int, int]:
    """Both port-security totals exclude one MAC per port."""
    suffix = r" in System \(excluding one mac per port\)\s*:\s*(\d+)"
    total = lines.expect("Total Addresses" + suffix)
    limit = lines.expect("Max Addresses limit" + suffix)
    lines.finish()
    return int(total[1]), int(limit[1])
