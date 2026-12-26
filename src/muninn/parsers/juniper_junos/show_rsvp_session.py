"""Parser for Junos 'show rsvp session' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import insert, junos_lines, store_fields
from muninn.parsers.juniper_junos._rsvp_sessions import (
    Destination,
    Direction,
    LspName,
    SessionEntry,
    SessionTotals,
    sections,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_rsvp_session import (
        ShowRsvpSessionResultWithNulls,
    )


class RsvpDirection(SessionTotals):
    """RSVP sessions keyed by destination, source, and LSP name."""

    sessions: dict[Destination, dict[SourceAddress, dict[LspName, SessionEntry]]]


class ShowRsvpSessionResult(TypedDict):
    """Reported directions and their session tables."""

    directions: dict[Direction, RsvpDirection]


_HEADING = "To From State Rt Style Labelin Labelout LSPname"
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+(?P<state>\S+)\s+(?P<active_route>\S+)\s+"
    r"(?P<style>\d+\s+\S+|[^\d\s]\S*)\s+(?P<label_in>\S+)\s+(?P<label_out>\S+)\s+(\S+)"
)


def _session(line: str, heading: str) -> re.Match[str] | None:
    # A blank Rt otherwise takes the leading number from Style. Align sparse
    # rows on the name, since the widths of the addresses and state can vary.
    parts = line.split()
    if heading and 3 < len(parts) < 9:
        offset = line.rindex(parts[-1]) - heading.index("LSPname")
        starts = [heading.index(key) + offset for key in heading.split()[3:]]
        state = len(line) - len(line.split(maxsplit=2)[2])
        prefix = line[: starts[0]].split()
        if (prefix == parts[:2] and offset >= 0) or (
            prefix == parts[:3] and heading.index("State") + offset >= state
        ):
            values = [
                line[left:right].strip() or "-" for left, right in pairwise(starts)
            ]
            state_value = parts[2] if len(prefix) == 3 else "-"
            line = " ".join([*parts[:2], state_value, *values, parts[-1]])
    return _ROW.fullmatch(line)


def _direction(totals: SessionTotals, rows: list[str]) -> RsvpDirection:
    result = RsvpDirection(**totals, sessions={})
    heading = ""
    lines = iter(rows)
    for line in lines:
        if " ".join(line.split()) == _HEADING:
            heading = line
            continue
        row = _session(line, heading)
        if not row and heading and re.match(rf"{IPV4_ADDRESS}\s+\S+\s+\S+", line):
            # Preserve blank labels when the name wraps onto its own line.
            state = len(line) - len(line.split(maxsplit=2)[2])
            width = state + heading.index("LSPname") - heading.index("State")
            line = (line + " ").ljust(width) + next(lines, "")
            row = _session(line, heading)
        if not row or not populated(row[8]):
            raise ValueError(f"Invalid RSVP session: {line}")
        entry: dict[str, object] = {}
        store_fields(entry, row, SessionEntry)
        paths = result["sessions"].setdefault(row[1], {}).setdefault(row[2], {})
        insert(paths, row[8], cast(SessionEntry, entry), line)
    if (
        totals.get("total_displayed", totals.get("session_count")) != 0
        and not result["sessions"]
    ):
        raise ValueError(f"Missing RSVP sessions: {rows}")
    return result


@register(OS.JUNIPER_JUNOS, "show rsvp session transit")
@register(OS.JUNIPER_JUNOS, "show rsvp session")
class ShowRsvpSessionParser(
    BaseParser[ShowRsvpSessionResult, "ShowRsvpSessionResultWithNulls"]
):
    """Parse Junos 'show rsvp session' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowRsvpSessionResult:
        """Read all reported directions, including explicitly empty ones."""
        lines = junos_lines(output, r"show rsvp session(?: transit)?")
        directions: dict[str, RsvpDirection] = {}
        for direction, totals, rows in sections(lines, "RSVP"):
            insert(directions, direction, _direction(totals, rows), direction)
        if not directions:
            raise ValueError("No RSVP session sections found")
        return ShowRsvpSessionResult(directions=directions)
