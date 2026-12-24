"""Read ordered sections in IOS-XE security reports."""

import re
from collections import deque


class Lines:
    """Consume nonblank lines, reporting the first unexpected row."""

    def __init__(self, output: str) -> None:
        self.rows = deque(line.strip() for line in output.splitlines() if line.strip())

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
        if match and match[1].casefold() not in {
            "-",
            "--",
            "none",
            "not set",
            "not applicable",
            "n/a",
            "unknown",
        }:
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

    def comma_list(self, first: str) -> str:
        """Join only continuations signaled by a trailing comma."""
        while first.endswith(","):
            first += " " + self.expect(r"[^:]+")[0]
        return first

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
