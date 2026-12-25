"""Consume ordered IOS-XR sections with optional command echo and timestamp."""

import re
from collections.abc import Mapping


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
        self.take(r"(?:.*#\s*)?show .+")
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
