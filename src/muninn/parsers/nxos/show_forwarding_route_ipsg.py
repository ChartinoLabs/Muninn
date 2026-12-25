"""Parse NX-OS 'show forwarding route ipsg' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import table_cells
from ._tables import NUMBER, blocks, insert, number_or_word, present, raw_lines, wrapped
from .show_forwarding_ipv4_route import NextHop, TableName

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_route_ipsg import (
        ShowForwardingRouteIpsgResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Slot number.")]


class IpsgPath(TypedDict):
    """IP source guard forwarding path."""

    interface: NotRequired[str]
    labels: NotRequired[int | str]
    partial_install: NotRequired[str]


class IpsgRoute(TypedDict):
    """Forwarding paths by next hop."""

    next_hops: dict[NextHop, IpsgPath]


class IpsgVrf(TypedDict):
    """IPv4 tables under a named VRF."""

    tables: dict[TableName, dict[Prefix, IpsgRoute]]


class IpsgTables(TypedDict, total=False):
    """Tables with and without a VRF qualifier."""

    max_display_count: int
    vrfs: dict[VrfName, IpsgVrf]
    tables: dict[TableName, dict[Prefix, IpsgRoute]]


class ShowForwardingRouteIpsgResult(IpsgTables):
    """Tables appear directly when the CLI omits the slot heading."""

    slots: NotRequired[dict[Slot, IpsgTables]]


_HEADER = "Prefix | Next-hop | Interface | Labels | Partial Install"
_ROW = re.compile(
    rf"({IPV4_PREFIX}) ({IPV4_ADDRESS}) ({INTERFACE_NAME}|--?|N/A) (\S+) (\S+)"
)


def _routes(rows: list[str]) -> dict[str, IpsgRoute]:
    routes: dict[str, IpsgRoute] = {}
    if not rows or " ".join(rows[0].split()) != _HEADER:
        raise ValueError(f"Expected IPSG columns: {rows[:1]}")
    positions = tuple(
        rows[0].index(word)
        for word in ("Prefix", "Next-hop", "Interface", "Labels", "Partial")
    )
    pattern = rf"{IPV4_PREFIX} +{IPV4_ADDRESS} +\S+.*"
    labeled = rf"{IPV4_PREFIX} +{IPV4_ADDRESS} +{INTERFACE_NAME} +{NUMBER} +\S+"
    for row in wrapped(wrapped(rows[1:], labeled), pattern):
        cells = row.split()
        if len(cells) == 3 and re.fullmatch(INTERFACE_NAME, cells[2]):
            cells.extend(["-", "-"])
        else:
            cells = table_cells(row, positions)
        if not (match := _ROW.fullmatch(" ".join(cell or "-" for cell in cells))):
            raise ValueError(f"Invalid IPSG row: {row}")
        path = IpsgPath()
        if present(match[3]):
            path["interface"] = canonical_interface_name(match[3], os=OS.CISCO_NXOS)
        if present(match[4]):
            path["labels"] = number_or_word(match[4])
        if present(match[5]):
            path["partial_install"] = match[5]
        route = routes.setdefault(match[1], {"next_hops": {}})
        insert(route["next_hops"], match[2], path)
    return routes


def _tables(rows: list[str], scope: IpsgTables) -> None:
    limit = rf"INFO: Displaying upto ({NUMBER}) routes as requested by the user"
    if rows and (count := re.fullmatch(limit, rows[0])):
        if present(count[1]):
            scope["max_display_count"] = int(count[1])
        rows.pop(0)
    for header, body in blocks(rows, r"IPv4 routes for table (?:([^/]+)/)?([^/ ]+)"):
        if header[1]:
            vrfs = scope.setdefault("vrfs", {})
            tables = vrfs.setdefault(header[1], {"tables": {}})["tables"]
        else:
            tables = scope.setdefault("tables", {})
        insert(tables, header[2], _routes(body))


@register(
    OS.CISCO_NXOS,
    r"show forwarding route ipsg(?: max-display-count (?P<count>\d+))?"
    r"(?: module (?P<module>\d+))? vrf (?P<vrf>[^\s|]+)",
    doc_template="show forwarding route ipsg [max-display-count <count>] "
    "[module <module>] vrf <vrf>",
)
class ShowForwardingRouteIpsgParser(
    BaseParser[ShowForwardingRouteIpsgResult, "ShowForwardingRouteIpsgResultWithNulls"]
):
    """Parse show forwarding route ipsg on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowForwardingRouteIpsgResult:
        """Parse the CLI output."""
        rows = [
            line.strip()
            for line in raw_lines(output)
            if not re.fullmatch(r"[-+]+|=+", line.strip())
        ]
        result = ShowForwardingRouteIpsgResult()
        if rows and rows[0].startswith("slot "):
            slots: dict[str, IpsgTables] = {}
            for header, body in blocks(rows, r"slot +(\d+)"):
                _tables(body, insert(slots, header[1], IpsgTables()))
            result["slots"] = slots
        else:
            _tables(rows, result)
        return result
