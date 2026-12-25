"""Session statistics shared by global and VRF policy-firewall reports."""

import re
from typing import NotRequired, TypedDict

from muninn.parsers.iosxe._inspect import NUMBER, Protocol, counters, is_missing
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH_SPACE


class AgingPeriod(TypedDict):
    """Aggressive aging period state and event count."""

    state: NotRequired[str]
    event_count: NotRequired[int]


class SessionCounts(TypedDict):
    """Session count and number of times the limit was exceeded."""

    count: NotRequired[int]
    exceed: NotRequired[int]


class FirewallStats(TypedDict):
    """Session aging and half-open counters."""

    total_session_aggressive_aging: NotRequired[AgingPeriod]
    half_open: NotRequired[dict[Protocol, SessionCounts]]
    tcp_syn_flood_half_open: NotRequired[SessionCounts]
    half_open_aggressive_aging: NotRequired[AgingPeriod]


def table_counts(
    lines: Lines, row: re.Match[str], starts: tuple[int, ...]
) -> list[str]:
    """Use column positions for blank cells and token order for full rows."""
    tail = row[0][row.end(1) :]
    if not tail:
        # A long label can push the counters onto the next line.
        rest = lines.take(rf"{NUMBER}(?:\s+{NUMBER}){{{len(starts) - 1}}}")
        if not rest:
            raise ValueError(f"Missing counters: {row[0]} {lines.next_line}")
        tail = rest[0]
    values = re.findall(NUMBER, tail)
    if len(values) == len(starts):
        return values
    cells = [""] * len(starts)
    for match in re.finditer(NUMBER, tail):
        offset = row.end(1) + match.start()
        column = min(range(len(starts)), key=lambda i: abs(offset - starts[i]))
        if cells[column]:
            raise ValueError(f"Misaligned counters: {row[0]}")
        cells[column] = match[0]
    return cells


def _half_open(lines: Lines) -> dict[str, SessionCounts]:
    header = lines.expect(r"Protocol\s+(Session Cnt)\s+(Exceed)")
    lines.expect(SEPARATOR_DASH_SPACE)
    protocols: dict[str, SessionCounts] = {}
    while row := lines.take(rf"(\S+)(?:\s+{NUMBER}){{0,2}}"):
        if row[1] in protocols:
            raise ValueError(f"Duplicate protocol: {row[0]}")
        count, exceed = table_counts(lines, row, (header.start(1), header.start(2)))
        protocols[row[1]] = SessionCounts(**counters(count=count, exceed=exceed))
    if not protocols:
        raise ValueError(f"Expected protocol counters: {lines.next_line}")
    return protocols


def _period(row: re.Match[str]) -> AgingPeriod:
    period = AgingPeriod(**counters(event_count=row[2]))
    if not is_missing(row[1]):
        period["state"] = row[1]
    return period


def session_stats(lines: Lines, stats: FirewallStats) -> None:
    """Read aging events and the protocol table for a single scope."""
    aging = rf" Aggressive Aging Period (.+), Event Count:\s*({NUMBER})"
    if row := lines.take("Total Session" + aging):
        stats["total_session_aggressive_aging"] = _period(row)
    if lines.take("Half Open"):
        stats["half_open"] = _half_open(lines)
    if row := lines.take(
        rf"TCP Syn Flood Half Open Count:\s*({NUMBER}), Exceed:\s*({NUMBER})"
    ):
        stats["tcp_syn_flood_half_open"] = SessionCounts(
            **counters(count=row[1], exceed=row[2])
        )
    if row := lines.take("Half Open" + aging):
        stats["half_open_aggressive_aging"] = _period(row)
