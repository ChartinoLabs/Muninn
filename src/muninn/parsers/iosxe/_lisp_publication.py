"""Locator details shared by LISP publisher and publication tables."""

import re
from collections.abc import Iterator
from typing import TypedDict, cast

from ._cli import NUMBER, PLACEHOLDER
from ._evpn import cells
from ._fields import add, blocks
from ._lisp_reports import match_row, present, values
from ._security import IP_ADDRESS


def _separate_priority(raw: str, boundary: int) -> str:
    """A full-width locator can touch the priority/weight pair."""
    if re.fullmatch(IP_ADDRESS, raw[:boundary].lstrip()) and re.match(
        rf"{NUMBER}/{NUMBER}\s", raw[boundary:]
    ):
        return raw[:boundary] + " " + raw[boundary:]
    return raw


def detail_rows(lines: list[str]) -> Iterator[str]:
    """Restore missing locator columns before folding whitespace in detail lines."""
    offsets: list[int] = []
    width = 0
    metrics = False
    pending = iter(lines)
    for raw in pending:
        if offsets and re.fullmatch(rf"{IP_ADDRESS}\*?", raw.strip()):
            # A long IPv6 locator can occupy a line of its own.
            raw += " " + next(pending, "").strip()
        elif metrics:
            raw = _separate_priority(raw, offsets[1])
        line = " ".join(raw.split())
        if line.startswith(("Locator ", "PETR ")) and "Pri/Wgt" in line:
            offsets = [m.start() for m in re.finditer(r"Registering ETR|\S+", raw)]
            metrics = line.endswith(" Domain-ID/MH-ID Metric")
            # The Scope column contains two words, e.g. "IPv4 none".
            width = len(offsets) + int("Scope" in line)
        elif 1 < len(line.split()) < width and re.fullmatch(
            rf"{IP_ADDRESS}\*?", line.split()[0]
        ):
            values = cells(raw, offsets)
            # Only fill gaps between printed cells. A short row must still fail.
            while not values[-1]:
                values.pop()
            line = " ".join(value or "-" for value in values)
        yield line


class PublishedLocator(TypedDict, total=False):
    """Locator advertised by a publisher."""

    priority: int
    weight: int
    state: str
    encap_iid: str
    rdp: str
    domain_id: str
    multihoming_id: str
    metric: int
    affinity_ids: list[str]


def locator_affinities(rows: list[str]) -> list[str]:
    """Preserve the order and multiplicity of reported affinity IDs."""
    if not rows:
        return []
    if len(rows) > 1:
        raise ValueError(f"Unexpected locator attribute: {rows[1]}")
    ids = match_row(rf"Affinity-id: ({NUMBER}(?: *, *{NUMBER})*)", rows[0])[1]
    return [value for value in re.split(r" *, *", ids) if present(value)]


PRIORITY_WEIGHT = rf"(?:(?P<priority>{NUMBER})/(?P<weight>{NUMBER})|{PLACEHOLDER})"


def published_locators(rows: list[str]) -> dict[str, PublishedLocator]:
    """Parse a publisher's locator table and optional affinity lines."""
    match_row(
        r"Locator Pri/Wgt State Encap-IID(?: RDP| Domain-ID/MH-ID Metric)?", rows[0]
    )
    pattern = (
        rf"({IP_ADDRESS}) {PRIORITY_WEIGHT} (?P<state>\S+)"
        rf"(?: (?P<encap_iid>{NUMBER}))?"
    )
    if rows[0].endswith(" RDP"):
        pattern += r"(?: \[(?P<rdp>[^\]]+)\])?"
    elif rows[0].endswith(" Metric"):
        pair = rf"(?P<domain_id>{NUMBER})/(?P<multihoming_id>{NUMBER})"
        pattern += rf"(?: (?:{pair}|{PLACEHOLDER})(?: (?P<metric>{NUMBER}))?)?"
    locators: dict[str, PublishedLocator] = {}
    for row, details in blocks(rows[1:], pattern):
        entry = cast(
            PublishedLocator,
            values(row, numbers=("priority", "weight", "metric")),
        )
        if ids := locator_affinities(details):
            entry["affinity_ids"] = ids
        add(locators, row[1], entry, row[0])
    if not locators:
        raise ValueError(f"No locators after {rows[0]}")
    return locators
