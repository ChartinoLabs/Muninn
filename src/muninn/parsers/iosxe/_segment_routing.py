"""Shared IOS-XE segment routing tables and identifiers."""

import re
from collections.abc import Mapping
from typing import Annotated, NotRequired, TypedDict

from muninn.schema import SchemaDoc

from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value

PolicyName = Annotated[str, SchemaDoc("Segment routing policy name.")]
Preference = Annotated[str, SchemaDoc("Candidate path preference.")]
SegmentListName = Annotated[str, SchemaDoc("Segment list name.")]


def sr_lines(output: str) -> MplsLines:
    """Read the optional command echo before a segment routing report."""
    lines = MplsLines(output)
    lines.accept(r"(?i)(?:\S+[#>]\s*)?sh(?:ow)? segment-routing .+")
    return lines


def check_key(entries: Mapping[str, object], key: str, line: str) -> None:
    """Reject duplicate or missing identifiers."""
    if not has_value(key) or key in entries:
        raise ValueError(f"Missing or duplicate identifier: {line}")


def columns(header: str, line: str, *, right: bool = False) -> list[str]:
    """Match sparse cells to the closest heading, allowing full rows to shift."""
    headings = list(re.finditer(r"\S+", header))
    cells = list(re.finditer(r"(?i:not set)|\S+", line))
    if len(cells) == len(headings):
        return [cell[0] for cell in cells]
    values = [""] * len(headings)
    # Prefix map columns are right aligned and shift with the prefix length.
    offset = cells[0].end() - headings[0].end() if right else 0
    positions = [h.end() + offset if right else h.start() for h in headings]
    for cell in cells:
        pos = cell.end() if right else cell.start()
        index = min(range(len(positions)), key=lambda i: abs(pos - positions[i]))
        if values[index]:
            raise ValueError(f"Invalid table row: {line}")
        values[index] = cell[0]
    return values


class LabelBlock(TypedDict):
    """MPLS label range, state, and default indicator."""

    min_label: NotRequired[int]
    max_label: NotRequired[int]
    state: NotRequired[str]
    default: NotRequired[str]


def label_block(output: str) -> LabelBlock:
    """Read the label block shared by the global and local tables."""
    lines = sr_lines(output)
    header = lines.take(r"LABEL-MIN\s+LABEL_MAX\s+STATE\s+DEFAULT")
    raw = lines.raw
    row = lines.take(r".+")
    lines.finish()
    if match := re.fullmatch(
        rf"{NUMBER}\s+{NUMBER}\s+(\S+(?: \S+)*)\s+({PLACEHOLDER}|\S+)", row[0]
    ):
        low, high, state, default = match.groups()
    else:
        low, high, state, default = columns(header[0], raw)
    block = LabelBlock()
    try:
        if has_value(low):
            block["min_label"] = int(low)
        if has_value(high):
            block["max_label"] = int(high)
    except ValueError as exc:
        raise ValueError(f"Invalid label block: {row[0]}") from exc
    if has_value(state):
        block["state"] = state
    if has_value(default):
        block["default"] = default
    if not block:
        raise ValueError(f"Missing label block: {row[0]}")
    return block
