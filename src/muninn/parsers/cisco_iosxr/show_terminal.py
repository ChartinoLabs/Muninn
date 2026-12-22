"""Parse IOS-XR show terminal."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_terminal import TerminalWithNulls


class Terminal(TypedDict, total=False):
    """Console settings."""

    line: str
    location: str
    type: str
    length_lines: int
    width_columns: int
    baud_rate: int
    parity: str
    stop_bits: int | float
    data_bits: int
    template: str
    capabilities: str
    allowed_transports: list[str]


_SERIAL = re.compile(
    r'Baud rate \(TX/RX\) is (\d+), "([^"]+)" Parity, '
    r"(\d+(?:\.\d+)?) stopbits, (\d+) databits"
)


def _transports(line: str, result: Terminal) -> None:
    allowed = line.removeprefix("Allowed transports are ").removesuffix(".")
    if allowed.lower() not in {"", "none", "-", "n/a"}:
        result.setdefault("allowed_transports", []).extend(
            allowed.replace(",", " ").split()
        )


@register(OS.CISCO_IOSXR, "show terminal")
class ShowTerminalParser(BaseParser[Terminal, "TerminalWithNulls"]):
    """Parse show terminal."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> Terminal:
        """Read IOS-XR terminal output."""
        result: Terminal = {}
        output = re.sub(r",\r?\n[ \t]+(?=[\w-]+[,.])", ", ", output)
        for raw in output.splitlines():
            line = raw.strip()
            if m := re.fullmatch(
                r'Line "([^"]+)", Location "([^"]+)", Type "([^"]+)"', line
            ):
                result.update(line=m[1], location=m[2], type=m[3])
            elif m := re.fullmatch(r"Length: (\d+) lines, Width: (\d+) columns", line):
                result.update(length_lines=int(m[1]), width_columns=int(m[2]))
            elif m := _SERIAL.fullmatch(line):
                result.update(
                    baud_rate=int(m[1]),
                    parity=m[2],
                    stop_bits=float(m[3]) if "." in m[3] else int(m[3]),
                    data_bits=int(m[4]),
                )
            elif line.startswith("Template: "):
                result["template"] = line.removeprefix("Template: ")
            elif line.startswith("Capabilities: "):
                result["capabilities"] = line.removeprefix("Capabilities: ")
            elif line.startswith("Allowed transports are "):
                _transports(line, result)
            elif line.startswith(('Line "', "Length: ", "Baud rate (TX/RX) is ")):
                raise ValueError(f"Malformed terminal setting: {line}")
        if not result:
            raise ValueError("Missing terminal settings")
        return result
