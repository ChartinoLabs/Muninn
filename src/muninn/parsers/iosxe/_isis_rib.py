"""Route attributes common to IPv4 and IPv6 IS-IS local RIBs."""

import re
from collections.abc import Iterator, Mapping

from muninn.parsers.iosxe._isis import PREFIX_ATTR, fields, prefix_attributes
from muninn.patterns import SEPARATOR_DASH_SPACE_RE

_LEGEND = {
    "Repair path attributes:",
    "DS - Downstream, LC - Linecard-Disjoint, NP - Node-Protecting",
    "PP - Primary-Path, SR - SRLG-Disjoint",
}
ATTRS = rf"(?:\s+prefix attr {PREFIX_ATTR})?(?:\s+source router id: (\S+))?"
FLAGS = r"(?:\([^)]+\))+"


def route_groups(rows: list[str]) -> Iterator[tuple[str | None, list[str]]]:
    """Split the base table and any Flex-algo tables, retaining empty ones."""
    algorithm = None
    group: list[str] = []
    for row in rows:
        if row in _LEGEND or SEPARATOR_DASH_SPACE_RE.fullmatch(row):
            continue
        if match := re.fullmatch(r"Flex-algo (\d+)", row):
            if algorithm or group:
                yield algorithm, group
            algorithm, group = match[1], []
        else:
            group.append(row)
    if algorithm or group:
        yield algorithm, group


def path_attributes(entry: Mapping[str, object], row: str) -> bool:
    """Read prefix flags, router ID, or path markers."""
    if match := re.fullmatch(rf"prefix attr: {PREFIX_ATTR}", row):
        fields(entry, row, prefix_attr=prefix_attributes(*match.groups()))
    elif match := re.fullmatch(r"(?i:source router id): (\S+)", row):
        fields(entry, row, source_router_id=match[1])
    elif re.fullmatch(FLAGS, row):
        fields(entry, row, flags=re.findall(r"\(([^)]+)\)", row))
    else:
        return False
    return True
