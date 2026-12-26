"""Parse IOS-XE 'show access-tunnel summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, counter_value, is_placeholder, sparse_row
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_access_tunnel_summary import (
        AccessTunnelResultWithNulls,
    )

VrfId = Annotated[str, SchemaDoc("Numeric VRF ID.")]


class AccessTunnel(TypedDict, total=False):
    """Tunnel endpoints and operational data."""

    rloc_ip: str
    ap_ip: str
    source_port: int
    destination_port: int
    if_id: str
    uptime: str


class AccessTunnelResult(TypedDict):
    """Access tunnels by VRF ID and interface name."""

    data_tunnels: NotRequired[int]
    vrfs: dict[VrfId, dict[InterfaceName, AccessTunnel]]


def _gaps(lines: Lines) -> tuple[int, ...]:
    divider = lines.expect("[- ]+")[0]
    return tuple(m.start() - 1 for m in re.finditer(r"(?<= )-", divider))


def _endpoints(
    lines: Lines, vrfs: dict[str, dict[str, AccessTunnel]]
) -> dict[str, AccessTunnel | None]:
    lines.expect(
        r"Name\s+RLOC IP\(Source\)\s+AP IP\(Destination\)\s+VRF ID"
        r"\s+Source Port\s+Destination Port"
    )
    gaps = _gaps(lines)
    tunnels: dict[str, AccessTunnel | None] = {}
    while lines.rows and not lines.take(r"Name\s+IfId\s+Uptime"):
        lines.rows[0] = sparse_row(lines.next_line, gaps)
        row = lines.client(
            rf"({INTERFACE_NAME})\s+({CELL})\s+({CELL})\s+(\d+)\s+({CELL})\s+({CELL})"
        )
        if not row:
            raise ValueError(f"Invalid access tunnel: {lines.next_line}")
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        entry: AccessTunnel = {}
        if not is_placeholder(row[2]):
            entry["rloc_ip"] = row[2]
        if not is_placeholder(row[3]):
            entry["ap_ip"] = row[3]
        if (port := counter_value(row[5], row[0])) is not None:
            entry["source_port"] = port
        if (port := counter_value(row[6], row[0])) is not None:
            entry["destination_port"] = port
        add(vrfs.setdefault(row[4], {}), name, entry, row[0])
        # The uptime table has no VRF to disambiguate repeated names.
        tunnels[name] = None if name in tunnels else entry
    return tunnels


@register(OS.CISCO_IOSXE, "show access-tunnel summary")
class ShowAccessTunnelSummaryParser(
    BaseParser[AccessTunnelResult, "AccessTunnelResultWithNulls"]
):
    """Parse access tunnel statistics and both interface tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> AccessTunnelResult:
        """Join uptime rows to endpoints by tunnel name."""
        lines = Lines(output, cls.command)
        lines.expect("Access Tunnels General Statistics:")
        result: AccessTunnelResult = {"vrfs": {}}
        count = lines.number(r"Number of AccessTunnel Data Tunnels\s*=\s*(.+)")
        if count is not None:
            result["data_tunnels"] = count
        tunnels = _endpoints(lines, result["vrfs"])
        if not tunnels:
            raise ValueError("No access tunnels found")
        gaps = _gaps(lines) if lines.rows else ()
        while lines.rows:
            lines.rows[0] = sparse_row(lines.next_line, gaps)
            row = lines.client(rf"({INTERFACE_NAME})\s+({CELL})\s+(.+)")
            if not row:
                raise ValueError(f"Invalid uptime row: {lines.next_line}")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            entry = tunnels.pop(name, None)
            if entry is None:
                raise ValueError(
                    f"Unmatched, ambiguous, or duplicate uptime row: {row[0]}"
                )
            if not is_placeholder(row[2]):
                entry["if_id"] = row[2]
            if not is_placeholder(row[3]):
                entry["uptime"] = row[3]
        return result
