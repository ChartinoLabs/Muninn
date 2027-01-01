"""Shared parsing for global and routing-instance Junos BGP summaries."""

import re
from typing import TypedDict

from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._bgp_tables import (
    RibPrefixEntry,
    path_tables,
    rib_counts,
)
from muninn.parsers.juniper_junos._output import PLACEHOLDER, match_row
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    counters,
    insert_unique,
    output_lines,
    unwrap,
)
from muninn.patterns import IPV4_ADDRESS


class DefaultEbgpMode(TypedDict, total=False):
    """Default eBGP policy actions for each direction."""

    advertise: str
    receive: str


_THREADING = re.compile(r"Threading mode:\s+(.+)")
_ACTION = rf"(?:{PLACEHOLDER}|[^,\s]+)"
_MODE = re.compile(
    rf"Default eBGP mode:\s+advertise\s+-\s+({_ACTION}),\s+receive\s+-\s+({_ACTION})"
)
_PATH_ROW = re.compile(rf"(?:[^:\s]+\s+)?(?:{COUNT}\s+){{3}}{COUNT}(?:\s|$)")
_PEER_HEADER = re.compile(r"Peer\s+AS\s+InPkt\b")
_IPV6 = r"[\da-fA-F]*(?:::|:[\da-fA-F]*:[\da-fA-F]*:)[\da-fA-F.:]*(?:%\S+)?"
_ADDRESS = rf"(?:{IPV4_ADDRESS}|{_IPV6})"
_AS = r"\d+(?:\.\d+)?"
# A lone state word must not shift into the age column on a short row.
_AGE = (
    r"(?:\d+[wd](?:\d+d)?\s+)?"
    rf"(?:\d+(?::\d+){{0,2}}|[a-zA-Z]+(?=\s)|(?i:never)|{PLACEHOLDER})"
)
_GLOBAL_TAIL = re.compile(r"(\S+\s+\S+)\s+(.+)")
_PEER_COUNTERS = ("in_pkt", "out_pkt", "out_queue", "flaps")


def _header(lines: list[str], count: str) -> dict[str, object]:
    groups = re.compile(
        rf"Groups:\s+({count})\s+Peers:\s+({count})\s+Down peers:\s+({count})"
    )
    result: dict[str, object] = {}
    totals = None
    for line in lines:
        if line.startswith("Threading mode:"):
            result["threading_mode"] = match_row(_THREADING, line)[1]
        elif line.startswith("Default eBGP mode:"):
            mode = match_row(_MODE, line)
            actions = DefaultEbgpMode()
            if populated(mode[1]):
                actions["advertise"] = mode[1]
            if populated(mode[2]):
                actions["receive"] = mode[2]
            if actions:
                result["default_ebgp_mode"] = actions
        elif line.startswith("Groups:"):
            totals = match_row(groups, line)
    if not totals:
        raise ValueError("Missing BGP summary header")
    result.update(counters(("groups", "peers", "down_peers"), totals.groups()))
    return result


def _peer(
    match: re.Match[str], inline: re.Pattern[str], *, instance: bool
) -> dict[str, object]:
    peer: dict[str, object] = dict(counters(_PEER_COUNTERS, match.groups()[2:6]))
    asn, age, state = match["asn"], match["age"], match["state"]
    if populated(asn):
        peer["peer_as"] = asn if instance or "." in asn else int(asn)
    if not instance and state is None:
        raise ValueError(f"Incomplete BGP peer row: {match[0]}")
    if not instance or populated(state):
        if re.search(r"[\d-]/|/[\d-]|/.*/", state) and not inline.fullmatch(state):
            raise ValueError(f"Invalid inline BGP counts: {match[0]}")
        # Keep the released global split, including the first of two inline
        # count groups in the second position of the two-word age column.
        if not instance and (legacy := _GLOBAL_TAIL.fullmatch(match["tail"])):
            age, state = legacy.groups()
        peer["state"] = state
    if not instance or populated(age):
        peer["last_up_down"] = age
    return peer


def _neighbors(
    lines: list[str], count: str, *, instance: bool
) -> dict[str, dict[str, object]]:
    if not lines:
        return {}
    fields = ("active", "received", "accepted", "damped")
    if "Active/Received/Damped" in lines[0]:
        fields = ("active", "received", "damped")
    counts = "/".join([rf"({count})"] * len(fields))
    rib = re.compile(rf"(\S+)\s*:\s+{counts}")
    inline = re.compile(rf"{counts}(?:\s+{counts})?")
    asn = rf"(?:{_AS}|{PLACEHOLDER})" if instance else _AS
    columns = (
        rf"(?P<asn>{asn})"
        + rf"\s+({count})" * len(_PEER_COUNTERS)
        + rf"\s+(?P<tail>(?P<age>{_AGE})(?:\s+(?P<state>.+))?)"
    )
    row = re.compile(rf"({_IPV6}|[^:\s]+)\s+{columns}")
    # Keep peer rows, wrapped columns and named RIBs together across notices.
    start = re.compile(rf"{_ADDRESS}(?:\s|$)|\S+\.\d+\s*:")
    rows = [
        line
        for line in lines[1:]
        if start.match(line)
        or row.fullmatch(line)
        or rib.fullmatch(line)
        or re.fullmatch(columns, line)
    ]
    neighbors: dict[str, dict[str, object]] = {}
    peer = None
    ribs: dict[str, RibPrefixEntry] = {}
    for line in unwrap(rows, _ADDRESS, columns):
        if match := row.fullmatch(line):
            peer = _peer(match, inline, instance=instance)
            insert_unique(neighbors, match[1], peer, line)
            ribs = {}
        elif peer is not None and (match := rib.fullmatch(line)):
            insert_unique(ribs, match[1], rib_counts(match.groups()[1:], fields), line)
            peer["ribs"] = ribs
        else:
            raise ValueError(f"Invalid BGP peer row: {line}")
    return neighbors


def _table_lines(lines: list[str], *, instance: bool) -> list[str]:
    """Keep wrapped names together with their counters across unrelated lines."""
    rows = []
    # A bare word can also name a table, but cannot replace a pending RIB name.
    name = None
    for line in lines:
        if instance and re.match(r"Table\s+Tot\s+Paths\b", line):
            rows.append(line)
        elif re.match(r"\S+\.\d+(?:\s|$)", line) or _PATH_ROW.match(line):
            if name and re.match(rf"{COUNT}\s", line):
                rows.append(name)
            rows.append(line)
            name = None
        elif re.fullmatch(r"[^:\s]+", line) and not (
            rows and re.fullmatch(r"\S+\.\d+", rows[-1])
        ):
            name = line
    return rows


def parse_summary(output: str, *, instance: bool) -> dict[str, object]:
    """Read both forms, respecting their different required counters and AS types."""
    lines = output_lines(output)
    count = COUNT if instance else r"\d+"
    result = _header(lines, count)
    start = next(
        (i for i, line in enumerate(lines) if _PEER_HEADER.match(line)), len(lines)
    )
    tables = _table_lines(lines[:start], instance=instance)
    if tables:
        result["tables"] = path_tables(tables, count=count, require_header=instance)
    neighbors = _neighbors(lines[start:], count, instance=instance)
    if neighbors or result.get("peers") == 0:
        result["neighbors"] = neighbors
    return result
