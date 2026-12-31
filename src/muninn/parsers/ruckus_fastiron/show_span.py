"""Parse Ruckus FastIron 'show span' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    columns,
    fields,
    insert,
    lines,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_span import ShowSpanResultWithNulls


class StpPort(TypedDict, total=False):
    """Port parameters for a spanning tree instance."""

    priority_hex: str
    path_cost: int
    state: str
    forward_transitions: int
    designated_cost: int
    designated_root: str
    designated_bridge: str


class StpVlan(TypedDict, total=False):
    """VLAN configuration status and global and per-port parameters."""

    configured: bool
    protocol: str
    root_id: str
    root_cost: int
    root_port: str
    priority_hex: str
    max_age_seconds: int
    hello_seconds: int
    hold_seconds: int
    forward_delay_seconds: int
    last_change_seconds: int
    change_count: int
    bridge_address: str
    ports: dict[InterfaceName, StpPort]


class ShowSpanResult(TypedDict):
    """STP instances and unconfigured VLANs."""

    vlans: dict[VlanId, StpVlan]


_SECTION = (
    r"(STP instance owned by VLAN|Spanning-tree is not configured on port-vlan) (\d+)"
)
_TIMERS = (
    "max_age_seconds",
    "hello_seconds",
    "hold_seconds",
    "forward_delay_seconds",
    "last_change_seconds",
)


def _ports(rows: list[str]) -> dict[str, StpPort]:
    take(rows, "Port STP Parameters:")
    heading = take(
        rows, r"Port\s+Prio Path\s+State\s+Fwd\s+Design\s+Designated\s+Designated"
    )
    take(rows, r"Num\s+rity Cost\s+Trans\s+Cost\s+Root\s+Bridge")
    take(rows, "Hex")
    ports: dict[str, StpPort] = {}
    for row in rows:
        values = row.split()
        if len(values) != 8:
            values = columns(row, heading[0])
        if not any(values[1:]):
            raise ValueError(f"Invalid STP port: {row}")
        entry = fields(
            row,
            "priority_hex path_cost state forward_transitions designated_cost "
            "designated_root designated_bridge",
            values[1:],
            numbers=("path_cost", "forward_transitions", "designated_cost"),
        )
        insert(ports, port(values[0], row), cast(StpPort, entry), row)
    if not ports:
        raise ValueError("Missing STP ports")
    return ports


def _global(vlan: str, rows: list[str]) -> dict:
    protocol = take(rows, r"Global STP \((.+)\) Parameters:")
    heading = take(
        rows, r"VLAN Root\s+Root Root\s+Prio Max He- Ho- Fwd Last\s+Chg\s+Bridge"
    )
    take(rows, r"ID\s+ID\s+Cost Port\s+rity Age llo ld\s+dly Chang\s+cnt\s+Address")
    take(rows, r"Hex\s+sec sec sec sec sec")
    if not rows:
        raise ValueError("Missing global STP parameters")
    row = rows.pop(0)
    values = row.split()
    if len(values) != 12:
        # Restore the four-character VLAN field before reading adjacent timers.
        values = columns(row.rjust(len(row) + 4 - len(vlan)), heading[0])
    if values[0] != vlan or not any(values[1:]):
        raise ValueError(f"Invalid STP parameters: {row}")
    entry = fields(
        row,
        "root_id root_cost root_port priority_hex "
        + " ".join(_TIMERS)
        + " change_count bridge_address",
        values[1:],
        numbers=("root_cost", *_TIMERS, "change_count"),
    )
    if "root_port" in entry and entry["root_port"] != "Root":
        entry["root_port"] = port(entry["root_port"], row)
    entry["protocol"] = protocol[1]
    return entry


@register(OS.RUCKUS_FASTIRON, "show span")
class ShowSpanParser(BaseParser[ShowSpanResult, "ShowSpanResultWithNulls"]):
    """Parse 'show span'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanResult:
        """Parse the output of 'show span'."""
        vlans: dict[str, StpVlan] = {}
        for header, rows in blocks(lines(output, cls.command), _SECTION):
            vlan = header[2]
            if header[1].startswith("STP instance"):
                entry = cast(StpVlan, _global(vlan, rows))
                if rows:
                    entry["ports"] = _ports(rows)
            else:
                if rows:
                    raise ValueError(f"Unexpected STP row: {rows[0]}")
                entry = StpVlan(configured=False)
            insert(vlans, vlan, entry, header[0])
        return {"vlans": vlans}
