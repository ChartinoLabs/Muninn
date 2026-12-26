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


def rib_counts(values: tuple[str, ...]) -> RibPrefixEntry:
    """Read active, received, accepted, and damped prefix counts."""
    return cast(
        RibPrefixEntry, counters(("active", "received", "accepted", "damped"), values)
    )


def path_tables(lines: list[str]) -> dict[str, TableEntry]:
    """Associate a table name with its six counters on the following line."""
    if " ".join(lines[0].split()) != _TABLE_HEADER:
        raise ValueError(f"Invalid BGP table heading: {lines[0]}")
    tables: dict[str, TableEntry] = {}
    for i in range(1, len(lines), 2):
        name = lines[i]
        if not re.fullmatch(r"\S+", name) or i + 1 >= len(lines):
            raise ValueError(f"Invalid BGP table: {name}")
        row = lines[i + 1]
        if not (match := re.fullmatch(r"\s+".join([rf"({COUNT})"] * 6), row)):
            raise ValueError(f"Invalid BGP path counts for {name}: {row}")
        keys = (
            "total_paths",
            "active_paths",
            "suppressed",
            "history",
            "damp_state",
            "pending",
        )
        entry = cast(TableEntry, counters(keys, match.groups()))
        insert_unique(tables, name, entry, name)
    if not tables:
        raise ValueError("Missing BGP path counts")
    return tables
