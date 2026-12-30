"""IOS-XE L2 protocol tunnel table framing and counters."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.schema import SchemaDoc

from ._etherchannel import VALUE
from ._evpn import cells
from ._fields import cli_lines
from ._lag import columns
from ._mpls import NUMBER
from ._switching_ports import port_lines

ProtocolName = Annotated[str, SchemaDoc("Tunneled protocol name.")]


def tunnel_lines(output: str) -> tuple[str | None, list[str]]:
    """Read the encapsulation COS before either table format."""
    lines = cli_lines(output, aligned=True)
    if not lines or not (
        cos := re.fullmatch(
            rf"COS for Encapsulated Packets:\s*{NUMBER}", lines[0].strip()
        )
    ):
        raise ValueError(f"Missing encapsulation COS: {lines[:1]}")
    return cos[1], lines[1:]


def tunnel_table(
    lines: list[str], heading: tuple[str, str]
) -> tuple[list[str], Iterator[tuple[str, list[str]]]]:
    """Separate encapsulation settings and legend from the two-line heading."""
    for i, line in enumerate(lines):
        if " ".join(line.split()) == heading[0]:
            if (
                i + 2 >= len(lines)
                or " ".join(lines[i + 1].split()) != heading[1]
                or not SEPARATOR_DASH_SPACE_RE.fullmatch(lines[i + 2])
            ):
                raise ValueError(f"Invalid tunnel table: {lines[i : i + 3]}")
            starts = [m.start() for m in re.finditer("-+", lines[i + 2])]
            if len(starts) != len(heading[0].split()):
                raise ValueError(f"Invalid tunnel divider: {lines[i + 2]}")
            return (
                [item.strip() for item in lines[:i]],
                _rows(lines[i + 3 :], starts),
            )
    raise ValueError("Missing tunnel table heading")


def _rows(lines: list[str], starts: list[int]) -> Iterator[tuple[str, list[str]]]:
    """Preserve empty counters and the indentation of protocol continuations."""
    for line in port_lines(lines, starts[0], starts[1]):
        values = re.findall(VALUE, line)
        if len(values) < 2:
            raise ValueError(f"Invalid tunnel row: {line}")
        # Complete continuation rows may shift when a protocol overflows.
        missing = len(starts) - len(values)
        if missing in (1, 2) and line.startswith(" " * starts[missing]):
            values = [""] * missing + values
        elif missing:
            values = cells(line, starts)
        yield line, values


def counters(line: str, values: list[str], *names: str) -> dict[str, object]:
    """Omit unset thresholds, retaining numeric zeros."""
    return columns(
        line, [v if v != "----" else "" for v in values], dict.fromkeys(names, int)
    )
