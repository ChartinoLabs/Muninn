"""Shared columns and legend of the ArubaOS AP databases."""

import re
from typing import Annotated, TypedDict

from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import ipv4, join_names, table
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.schema import SchemaDoc

ApName = Annotated[str, SchemaDoc("Access point name.")]
ApAddress = Annotated[str, SchemaDoc("Access point IP address.")]


class ApFields(TypedDict, total=False):
    """AP identification, status with elapsed time, and controllers."""

    group: str
    ap_type: str
    status: str
    flags: str
    switch_ip: str
    standby_ip: str


_COLUMNS = [
    "Name",
    "Group",
    "AP Type",
    "IP Address",
    "Status",
    "Flags",
    "Switch IP",
    "Standby IP",
]
_SPECTRUM = '"Spectrum" followed by "^" indicates Local Spectrum Override in effect.'
_DEFINITION = r"\S+ = [^;\s]+(?: [^;\s]+)*"
_FLAGS = re.compile(rf"{_DEFINITION}(?:;\s+{_DEFINITION})*")


def database(lines: list[str], title: str) -> tuple[list[str], list[str]]:
    """Check the common heading and consume only the flag definitions."""
    columns, rows = table(lines, title)
    if columns[:8] != _COLUMNS:
        raise ValueError(f"Unexpected AP columns: {lines[2]}")
    data = []
    legend = False
    for row in rows:
        if row == _SPECTRUM or (
            row.startswith("Flags: ") and _FLAGS.fullmatch(row.removeprefix("Flags: "))
        ):
            legend = True
        elif not legend:
            data.append(row)
        elif not (row[0].isspace() and _FLAGS.fullmatch(row.lstrip())):
            raise ValueError(f"Unexpected AP legend line: {row}")
    if not data:
        raise ValueError(f"Missing rows in {title}")
    return columns[8:], join_names(data)


def _blank(parts: list[re.Match[str]], heading: str, row: str) -> int:
    """Use offsets from Status, since the columns to its left can shift."""
    status, following, last = parts[4:7]
    offset = following.start() - status.start()
    if following.start() - status.end() >= len("  Flags  ") and (
        IPV4_ADDRESS_RE.fullmatch(following[0])
        or offset == heading.index("Switch IP") - heading.index("Status")
    ):
        return 5
    # In the short table a single controller address can be either IP.
    if len(parts) == 7 and offset == heading.index("Flags") - heading.index("Status"):
        gap = last.start() - following.start()
        if gap == heading.index("Switch IP") - heading.index("Flags"):
            return 7
        if gap >= len("Flags  Switch IP  "):
            return 6
    raise ValueError(f"Ambiguous AP columns: {row}")


def ap_row(row: str, extra: int, heading: str) -> tuple[str, str, ApFields, list[str]]:
    """Keep single spaces in names and status, independent of header alignment."""
    parts = list(re.finditer(r"\S+(?: \S+)*", row))
    cells = [part[0] for part in parts]
    if len(cells) == 7 + extra:
        cells.insert(_blank(parts, heading, row), "")
    if len(cells) != 8 + extra:
        raise ValueError(f"Ambiguous AP columns: {row}")
    name, group, model, address, status, flags, switch, standby, *tail = cells
    if not populated(name) or not ipv4(address, row):
        raise ValueError(f"Missing AP identifier: {row}")
    entry = ApFields()
    if populated(group):
        entry["group"] = group
    if populated(model):
        entry["ap_type"] = model
    if populated(status):
        entry["status"] = status
    if populated(flags):
        entry["flags"] = flags
    if ipv4(switch, row):
        entry["switch_ip"] = switch
    if ipv4(standby, row):
        entry["standby_ip"] = standby
    return name, address, entry, tail
