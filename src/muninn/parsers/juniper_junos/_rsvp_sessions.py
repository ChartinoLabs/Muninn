"""Shared RSVP and MPLS LSP session headings, counters, and labels."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict, cast

from muninn.parsers.juniper_junos._mpls_fields import store_fields
from muninn.schema import SchemaDoc

Direction = Annotated[str, SchemaDoc("Session direction, such as Transit.")]
Destination = Annotated[str, SchemaDoc("Destination IP address.")]
LspName = Annotated[str, SchemaDoc("Label-switched path name.")]


class SessionTotals(TypedDict, total=False):
    """Session count and the separate totals for the displayed subset."""

    session_count: int
    total_displayed: int
    up: int
    down: int


class SessionEntry(TypedDict, total=False):
    """State, active route count, reservation style, and forwarding labels."""

    state: str
    active_route: int
    style: str
    label_in: int | str
    label_out: int | str


_TOTAL = re.compile(
    r"Total (?P<total_displayed>\S+) displayed, Up (?P<up>\S+), Down (?P<down>\S+)"
)


def sections(
    lines: list[str], protocol: str
) -> Iterator[tuple[str, SessionTotals, list[str]]]:
    """Pair each direction with its own rows and printed totals."""
    header = re.compile(
        rf"(Ingress|Egress|Transit) {protocol}: (?P<session_count>\S+) sessions"
    )
    index = 0
    while index < len(lines):
        if not (match := header.fullmatch(lines[index])):
            raise ValueError(f"Invalid {protocol} heading: {lines[index]}")
        index += 1
        start = index
        while index < len(lines):
            if footer := _TOTAL.fullmatch(lines[index]):
                break
            if lines[index].startswith("Total ") or header.fullmatch(lines[index]):
                raise ValueError(f"Expected {protocol} totals: {lines[index]}")
            index += 1
        else:
            raise ValueError(f"Missing {protocol} totals after {lines[-1]}")
        totals = SessionTotals()
        for counts in (match, footer):
            store_fields(cast(dict[str, object], totals), counts, SessionTotals)
        yield match[1], totals, lines[start:index]
        index += 1
