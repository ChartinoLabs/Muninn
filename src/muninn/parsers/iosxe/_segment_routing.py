"""Shared IOS-XE segment routing tables and identifiers."""

import re
from collections.abc import Mapping
from typing import Annotated, NotRequired, TypedDict

from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.schema import AreaId, SchemaDoc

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


Algorithm = Annotated[str, SchemaDoc("Algorithm printed in the map heading.")]
Protocol = Annotated[str, SchemaDoc("Advertising protocol.")]
RouterId = Annotated[str, SchemaDoc("Source router ID.")]


class PrefixSid(TypedDict, total=False):
    """Prefix SID and its label block attributes."""

    sid: int
    type: str
    range: int
    flags: str
    srgb: str


Advertisements = dict[Protocol, dict[AreaId, dict[RouterId, PrefixSid]]]


_SID_HEADER = r"Prefix/masklen\s+SID\s+Type\s+Range\s+Flags\s+SRGB"
_SID_ROW = rf"(?P<data>(?P<prefix>{IPV4_PREFIX})\s+.+?)"
_SID_SOURCE = rf"\s+(?P<protocol>\S+) Area (?P<area>\S+) (?P<router>{IPV4_ADDRESS})"
_NO_FLAGS = re.compile(
    rf"(\S+)\s+(\d+|{PLACEHOLDER})\s+({PLACEHOLDER}|\S+)\s+(\d+|{PLACEHOLDER})"
    rf"(?:\s{{7,}}({PLACEHOLDER}|\S+))?"
)


def _prefix_sid(header: str, row: re.Match[str], *, export: bool) -> PrefixSid:
    # A wide placeholder can shift all later cells. The gap after Range still
    # spans the entire Flags column. Keep existing connected-map interpretations.
    sparse = _NO_FLAGS.fullmatch(row["data"])
    if not export or not sparse:
        try:
            return _sid_values(row, columns(header, row["data"], right=True))
        except ValueError as exc:
            if not sparse:
                raise ValueError(f"Invalid prefix SID: {row[0]}") from exc
    prefix, sid, kind, size, srgb = sparse.groups("")
    return _sid_values(row, [prefix, sid, kind, size, "", srgb])


def _sid_values(row: re.Match[str], cells: list[str]) -> PrefixSid:
    prefix, sid, kind, size, flags, srgb = cells
    entry = PrefixSid()
    if has_value(sid):
        entry["sid"] = int(sid)
    if has_value(size):
        entry["range"] = int(size)
    if prefix != row["prefix"] or not (entry or has_value(kind)):
        raise ValueError(f"Invalid prefix SID: {row[0]}")
    if has_value(kind):
        entry["type"] = kind
    if has_value(flags):
        entry["flags"] = flags
    if has_value(srgb):
        entry["srgb"] = srgb
    return entry


def prefix_sids(lines: MplsLines, *, export: bool = False) -> dict[str, PrefixSid]:
    """Read a connected or exported prefix SID table."""
    header = lines.take(_SID_HEADER)
    prefixes: dict[str, PrefixSid] = {}
    while row := lines.accept(_SID_ROW):
        check_key(prefixes, row["prefix"], row[0])
        prefixes[row["prefix"]] = _prefix_sid(header[0], row, export=export)
    return prefixes


def advertised_sids(
    lines: MplsLines, *, export: bool = False
) -> dict[str, Advertisements]:
    """Read prefix SIDs with their advertising protocol, area, and router."""
    header = lines.take(f"({_SID_HEADER})" + r"\s+Source")
    prefixes: dict[str, Advertisements] = {}
    while row := lines.accept(_SID_ROW + _SID_SOURCE):
        if export and not (has_value(row["protocol"]) and has_value(row["area"])):
            raise ValueError(f"Missing prefix SID source: {row[0]}")
        protocols = prefixes.setdefault(row["prefix"], {})
        areas = protocols.setdefault(row["protocol"], {})
        routers = areas.setdefault(row["area"], {})
        check_key(routers, row["router"], row[0])
        routers[row["router"]] = _prefix_sid(header[1], row, export=export)
    return prefixes
