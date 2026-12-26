"""Shared identifiers, labeled fields, and peer tables in LISP multihoming reports."""

from collections.abc import Mapping
from ipaddress import ip_address
from typing import Annotated, TypedDict, cast

from muninn.os import OS
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import CELL, add, counter_value
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

from ._lisp_reports import present
from ._lisp_tables import table_rows

TopId = Annotated[str, SchemaDoc("LISP top ID.")]

TOP = r"LISP L2 Multihoming Information for LISP top ID (\d+)"
SITE = r"Multihoming Site ID:\s+(\d+)"
# Do not backtrack a printed weight into a blank reachability column.
PRIORITY_WEIGHT = rf"(?:({NUMBER})?\s*/(?:\s*({NUMBER})(?=\s))?+|{PLACEHOLDER})"


def address(value: str, line: str) -> str:
    """Check the address without changing its printed spelling."""
    try:
        ip_address(value)
    except ValueError as exc:
        raise ValueError(f"Invalid address: {line}") from exc
    return value


def fields(
    lines: Lines,
    entry: Mapping[str, object],
    labels: dict[str, str],
    numbers: tuple[str, ...] = (),
) -> None:
    """Consume the reported labels in a section, stopping at the next block."""
    target = cast(dict[str, object], entry)
    seen: set[str] = set()
    while lines.rows:
        label, sep, value = lines.next_line.partition(":")
        if not sep or label not in labels:
            break
        row = lines.rows.popleft()
        key = labels[label]
        if key in seen or key in target:
            raise ValueError(f"Duplicate field: {row}")
        seen.add(key)
        value = value.strip()
        if present(value):
            target[key] = counter_value(value, row) if key in numbers else value


class Preference(TypedDict, total=False):
    """Locator preference for traffic distribution."""

    priority: int
    weight: int


def preference(entry: Preference, priority: str | None, weight: str | None) -> None:
    """Fill the two numeric columns independently."""
    if priority and priority.isdecimal():
        entry["priority"] = int(priority)
    if weight and weight.isdecimal():
        entry["weight"] = int(weight)


class Peer(Preference, total=False):
    """Locator source and reachability as reported together in the State column."""

    source: str
    state: str


def peers(lines: Lines) -> dict[str, Peer]:
    """Read the common database and site locator table."""
    header = lines.expect(r"Locator\s+Pri/Wgt\s+Source\s+State")
    result: dict[str, Peer] = {}
    pattern = rf"({IP_ADDRESS})\s+{PRIORITY_WEIGHT}\s+({CELL})\s+(.+)"
    for row in table_rows(lines, header[0], pattern):
        peer = Peer()
        preference(peer, row[2], row[3])
        source, state = row[4], row[5]
        # A compound state can match both groups when the Source column is empty.
        if row.end(3) <= header[0].index("Source") and row.start(4) >= header[0].index(
            "State"
        ):
            source, state = "", row[0][row.start(4) :]
        if present(source):
            peer["source"] = source
        if present(state):
            peer["state"] = state
        add(result, address(row[1], row[0]), peer, row[0])
    if not result:
        raise ValueError(f"Missing locator row: {lines.next_line}")
    return result


class SiteSettings(TypedDict, total=False):
    """Common site and instance settings."""

    mode: str
    peer_sync: str
    stp_tracking: str
    interface_type: str
    interface: str
    interface_status: str
    l2_host_count: int


SITE_LABELS = {
    "Mode": "mode",
    "Peer Sync": "peer_sync",
    "STP Tracking": "stp_tracking",
    "Interface(s)": "interface",
    "Interface Status": "interface_status",
    "L2 Host Count": "l2_host_count",
}


def normalize_interface(entry: SiteSettings) -> None:
    """Keep the optional media label separate from the canonical interface name."""
    if name := entry.get("interface"):
        if name.startswith("Ethernet "):
            entry["interface_type"], name = name.split(maxsplit=1)
        if present(name):
            entry["interface"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        else:
            del entry["interface"]
