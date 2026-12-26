"""Read ordered IOS-XE MPLS sections without skipping unexpected rows."""

import re
from typing import Annotated

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

LDP_ID = rf"{IPV4_ADDRESS}:\d+"
IgpProtocol = Annotated[str, SchemaDoc("IGP protocol name.")]
IgpProcess = Annotated[str, SchemaDoc("IGP process name or number.")]
IGP_AREA = r"(\S+)\s+(\S+)\s+area\s+(\S+)"


PLACEHOLDER = r"(?i:--?|n/a|none|not set|unknown)"
# A placeholder leaves the numeric capture unset, including in multi-field rows.
NUMBER = rf"(?:(\d+)|{PLACEHOLDER})"


class MplsLines:
    """Keep one line of lookahead for optional fields and repeated blocks."""

    def __init__(self, output: str) -> None:
        lines = [line.rstrip() for line in output.splitlines() if line.strip()]
        if lines and re.fullmatch(
            r"(?i)(?:\S+[#>]\s*)?show mpls .+", lines[0].lstrip()
        ):
            lines.pop(0)
        if lines and re.fullmatch(r"\S+[#>]", lines[-1].lstrip()):
            lines.pop()
        self._lines = iter(lines)
        self.raw = next(self._lines, "")
        if self.line.startswith("Load for five secs:"):
            self.take(r"Load for five secs: .+")
            self.take(r"Time source is .+")

    @property
    def line(self) -> str:
        """Return the row without indentation for ordinary pattern matches."""
        return self.raw.lstrip()

    def accept(self, pattern: str) -> re.Match[str] | None:
        """Consume the next row only if it matches the full pattern."""
        match = re.fullmatch(pattern, self.line)
        if match:
            self.raw = next(self._lines, "")
        return match

    def take(self, pattern: str) -> re.Match[str]:
        """Require the next row to match."""
        if match := self.accept(pattern):
            return match
        raise ValueError(f"Unexpected MPLS row: {self.line or 'end of output'}")

    def finish(self) -> None:
        """Reject unexpected data after the last section."""
        if self.line:
            raise ValueError(f"Unexpected MPLS row: {self.line}")


def has_value(text: str) -> bool:
    """Check for an actual value in a field that can show a placeholder."""
    return bool(text) and not re.fullmatch(PLACEHOLDER, text)


def srlgs(lines: MplsLines) -> list[str] | None:
    """Read the link's shared risk groups, distinguishing None from a missing row."""
    row = lines.accept(rf"SRLGs:\s+({PLACEHOLDER}|\d+(?:\s+\d+)*)")
    if not row:
        return None
    return row[1].split() if has_value(row[1]) else []


EchoCode = Annotated[str, SchemaDoc("One-character MPLS echo return code.")]


def echo_codes(lines: MplsLines) -> dict[EchoCode, str]:
    """Read the return code legend shared by MPLS ping and traceroute."""
    codes: dict[str, str] = {}
    row = lines.take(r"Codes: (.+)")[1]
    while True:
        for field in row.removesuffix(",").split(", "):
            match = re.fullmatch(r"'(.)' - ([^,]+)", field)
            if not match or match[1] in codes:
                raise ValueError(f"Invalid or duplicate MPLS code: {row}")
            codes[match[1]] = match[2]
        if not row.endswith(","):
            break
        row = lines.take(r"'.' - .+")[0]
    lines.accept(r"Type escape sequence to abort\.")
    return codes
