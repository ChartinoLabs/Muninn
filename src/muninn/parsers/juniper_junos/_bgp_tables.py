"""Junos BGP path counters shared by summary and group displays."""

import re
from typing import Annotated, TypedDict, cast

from muninn.parsers.juniper_junos._route_output import COUNT, counters, insert_unique
from muninn.schema import SchemaDoc

GroupName = Annotated[str, SchemaDoc("BGP group name.")]


class RibPrefixEntry(TypedDict, total=False):
    """Prefix counts in a compact BGP row."""

    active: int
    received: int
    accepted: int
    damped: int


class TableEntry(TypedDict, total=False):
    """Path totals for a routing table."""

    total_paths: int
    active_paths: int
    suppressed: int
    history: int
    damp_state: int
    pending: int


class GroupTotals(TypedDict, total=False):
    """Overall group and peer statistics."""

    groups: int
    peers: int
    external: int
    internal: int
    down_peers: int
    flaps: int


_TOTALS = re.compile(
    rf"Groups:\s+({COUNT})\s+Peers:\s+({COUNT})\s+External:\s+({COUNT})\s+"
    rf"Internal:\s+({COUNT})\s+Down peers:\s+({COUNT})\s+Flaps:\s+({COUNT})"
)
RIB_COUNTS = rf"({COUNT})/({COUNT})/({COUNT})/({COUNT})"
RIB = re.compile(rf"(\S+)\s*:\s+{RIB_COUNTS}")
_TABLE_HEADER = "Table Tot Paths Act Paths Suppressed History Damp State Pending"


def split_totals(lines: list[str]) -> tuple[list[str], GroupTotals, list[str]]:
    """Separate BGP group blocks from the overall totals and RIBs."""
    for i, line in enumerate(lines):
        if m := _TOTALS.fullmatch(line):
            keys = ("groups", "peers", "external", "internal", "down_peers", "flaps")
            totals = cast(GroupTotals, counters(keys, m.groups()))
            return lines[:i], totals, lines[i + 1 :]
        if line.startswith("Groups:"):
            raise ValueError(f"Invalid BGP group totals: {line}")
    raise ValueError("Missing BGP group totals")


def rib_counts(
    values: tuple[str, ...],
    fields: tuple[str, ...] = ("active", "received", "accepted", "damped"),
) -> RibPrefixEntry:
    """Map the counts to the columns printed in the heading."""
    return cast(RibPrefixEntry, counters(fields, values))


def path_tables(
    lines: list[str], *, count: str = COUNT, require_header: bool = True
) -> dict[str, TableEntry]:
    """Read six path counters alongside or below each routing table name."""
    rows = iter(lines)
    if " ".join(lines[0].split()) == _TABLE_HEADER:
        next(rows)
    elif require_header:
        raise ValueError(f"Invalid BGP table heading: {lines[0]}")
    keys = (
        "total_paths",
        "active_paths",
        "suppressed",
        "history",
        "damp_state",
        "pending",
    )
    row = re.compile(r"(\S+)" + rf"\s+({count})" * len(keys))
    tables: dict[str, TableEntry] = {}
    for line in rows:
        if re.fullmatch(r"\S+", line):
            line = f"{line} {next(rows, '')}".rstrip()
        elif re.match(rf"{COUNT}\s", line):
            raise ValueError(f"Missing BGP table name: {line}")
        if not (match := row.fullmatch(line)):
            raise ValueError(f"Invalid BGP table row: {line}")
        entry = cast(TableEntry, counters(keys, match.groups()[1:]))
        insert_unique(tables, match[1], entry, line)
    if not tables:
        raise ValueError("Missing BGP path counts")
    return tables
