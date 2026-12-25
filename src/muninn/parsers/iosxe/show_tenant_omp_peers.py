"""Read IOS-XE tenant OMP peers, including peers without uptime or counters."""

import re
from collections import deque
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._sdwan import (
    PLACEHOLDERS,
    insert,
    read_cells,
    read_columns,
    read_heading,
    read_row,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_tenant_omp_peers import (
        ShowTenantOmpPeersResultWithNulls,
    )


class RouteStats(TypedDict):
    """Route counters in R/I/S order."""

    received: NotRequired[int]
    installed: NotRequired[int]
    sent: NotRequired[int]


class OmpPeerEntry(TypedDict):
    """Reported attributes of one tenant peer."""

    type: NotRequired[str]
    domain_id: NotRequired[int]
    overlay_id: NotRequired[int]
    site_id: NotRequired[int]
    state: NotRequired[str]
    uptime: NotRequired[str]
    routes: NotRequired[RouteStats]


class ShowTenantOmpPeersResult(TypedDict):
    """OMP peers keyed by peer IP address within the selected tenant."""

    peers: dict[NeighborAddress, OmpPeerEntry]


_FIELDS = {
    "type": "token",
    "domain_id": "number",
    "overlay_id": "number",
    "site_id": "number",
    "state": "token",
}
_COUNTERS = {"received": "number", "installed": "number", "sent": "number"}
_UPTIME = r"(?:\d+:\d{2}:\d{2}:\d{2}|(?i:never))"
_BLANK = "(?i:" + "|".join(map(re.escape, sorted(PLACEHOLDERS))) + ")"
_ROW = (
    rf"({IPV4_ADDRESS})(?=\s)(?P<cells>.*?)"
    rf"(?:\s+(?P<uptime>{_UPTIME}|{_BLANK}))?"
    rf"(?:\s+(?P<ris>\S+/\S+/\S+|{_BLANK}))?"
)

# Work from right to left so inserting a space leaves earlier offsets intact.
_BOUNDARIES = (
    ("UPTIME", rf"\S{_UPTIME}(?=\s|$)"),
    ("STATE", r"\d[^\s\d]"),
    ("ID", r"\S\d+(?=\s|$)"),
)


def _peer_row(rows: deque[str], heading: str) -> tuple[re.Match[str], str]:
    """Separate touching columns and rejoin a wrapped peer type."""
    line = rows[0]
    if (
        len(line.split()) == 2
        and len(line) >= heading.index("ID")
        and len(rows) > 1
        and re.match(r"\d+\s", rows[1])
    ):
        rows.popleft()
        padding = len(line) + 1 - heading.index("ID")
        heading = heading.replace("TYPE", "TYPE" + " " * padding)
        line += " " + rows[0]
    if len(line.split()) < len(heading.split()):
        for label, boundary in _BOUNDARIES:
            start = heading.index(label)
            if re.match(boundary, line[start - 1 :]):
                line = line[:start] + " " + line[start:]
    rows[0] = line
    return read_row(rows, _ROW), heading.partition("UPTIME")[0].rstrip()


def _peer_entry(row: re.Match[str], heading: str) -> OmpPeerEntry:
    fields = read_cells(row, heading, _FIELDS)
    if row["uptime"] and row["uptime"].lower() not in PLACEHOLDERS:
        fields["uptime"] = row["uptime"]
    if row["ris"] and row["ris"].lower() not in PLACEHOLDERS:
        values = row["ris"].lower().replace("n/a", "-").split("/")
        if counts := read_columns(row[0], values, _COUNTERS):
            fields["routes"] = counts
    if not fields:
        raise ValueError(f"Invalid OMP peer row: {row[0]}")
    return cast(OmpPeerEntry, fields)


@register(
    OS.CISCO_IOSXE,
    r"show tenant (?P<tenant>[^|\s]+) omp peers",
    doc_template="show tenant <tenant> omp peers",
)
class ShowTenantOmpPeersParser(
    BaseParser[ShowTenantOmpPeersResult, "ShowTenantOmpPeersResultWithNulls"]
):
    """Parse the peer table for a single tenant."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowTenantOmpPeersResult:
        """Return the printed peers, rejecting duplicate IPs and malformed rows."""
        rows = read_rows(output, r"tenant \S+ omp peers")
        heading = read_heading(
            rows, "DOMAIN OVERLAY SITE", "PEER TYPE ID ID ID STATE UPTIME R/I/S"
        )
        peers: dict[str, OmpPeerEntry] = {}
        while rows:
            row, columns = _peer_row(rows, heading)
            insert(peers, row[1], _peer_entry(row, columns), row[0])
        return ShowTenantOmpPeersResult(peers=peers)
