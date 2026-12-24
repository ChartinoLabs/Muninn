"""Read ordered IOS-XE MPLS sections without skipping unexpected rows."""

import re

from muninn.patterns import IPV4_ADDRESS

LDP_ID = rf"{IPV4_ADDRESS}:\d+"


class MplsLines:
    """Keep one line of lookahead for optional fields and repeated blocks."""

    def __init__(self, output: str) -> None:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if lines and re.fullmatch(r"(?:\S+#\s*)?show mpls ldp .+", lines[0]):
            lines.pop(0)
        if lines and re.fullmatch(r"\S+#", lines[-1]):
            lines.pop()
        self._lines = iter(lines)
        self.line = next(self._lines, "")
        if self.line.startswith("Load for five secs:"):
            self.take(r"Load for five secs: .+")
            self.take(r"Time source is .+")

    def accept(self, pattern: str) -> re.Match[str] | None:
        """Consume the next row only if it matches the full pattern."""
        match = re.fullmatch(pattern, self.line)
        if match:
            self.line = next(self._lines, "")
        return match

    def take(self, pattern: str) -> re.Match[str]:
        """Require the next row to match."""
        if match := self.accept(pattern):
            return match
        raise ValueError(f"Unexpected MPLS row: {self.line or 'end of output'}")
