"""Parse Ruckus FastIron 'show trunk' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    columns,
    flag,
    insert,
    lines,
    match_row,
    number,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_trunk import ShowTrunkResultWithNulls


TrunkId = Annotated[str, SchemaDoc("Trunk ID.")]


class TrunkPort(TypedDict, total=False):
    """Port columns in a configured or operational trunk."""

    port_name: str
    port_status: str
    monitor: str
    rx_mirror_port: str
    tx_mirror_port: str
    monitor_direction: str
    link_status: str
    port_state: str
    lacp_status: str


class Trunk(TypedDict):
    """Trunk parameters and members."""

    hw_trunk_id: int
    ports_configured: NotRequired[int]
    primary_port_monitored: NotRequired[str]
    duplex: NotRequired[str]
    speed: NotRequired[str]
    tag: NotRequired[bool]
    priority: NotRequired[str]
    active_ports: NotRequired[int]
    ports: dict[InterfaceName, TrunkPort]


class ShowTrunkResult(TypedDict, total=False):
    """Configured and operational trunks by ID."""

    configured_trunks: dict[TrunkId, Trunk]
    operational_trunks: dict[TrunkId, Trunk]


_CONFIGURED = {
    "Port Names": "port_name",
    "Port_Status": "port_status",
    "Monitor": "monitor",
    "Rx Mirr Port": "rx_mirror_port",
    "Tx Mirr Port": "tx_mirror_port",
    "Monitor Dir": "monitor_direction",
}
_OPERATIONAL = {
    "Link_Status": "link_status",
    "port_state": "port_state",
    "LACP_Status": "lacp_status",
}


def _port_value(key: str, value: str, row: str) -> str:
    return port(value, row) if key in {"rx_mirror_port", "tx_mirror_port"} else value


def _columns(
    header: re.Match[str], rows: list[str], labels: dict[str, str]
) -> dict[str, TrunkPort]:
    ports: dict[str, TrunkPort] = {}
    for name in header[1].split():
        insert(ports, port(name, header[0]), TrunkPort(), header[0])
    seen: set[str] = set()
    for row in rows:
        label, _, values = match_row(r"(.+?)(\s{2,})(.+)", row).groups()
        cells = values.split()
        if label == "Port Names" or (
            len(cells) < len(ports)
            and len(row) > header[0].rindex(header[1].split()[-1])
        ):
            # Preserve spaces in names and blank cells before the final port.
            text = tuple(range(len(ports) + 1)) if label == "Port Names" else (0,)
            cells = columns(row, header[0], text=text)[1:]
        if label not in labels or label in seen or len(cells) != len(ports):
            raise ValueError(f"Invalid trunk columns: {row}")
        seen.add(label)
        for entry, value in zip(ports.values(), cells, strict=True):
            if populated(value):
                cast(dict, entry)[labels[label]] = _port_value(
                    labels[label], value, row
                )
    return ports


def _ports(rows: list[str], *, configured: bool) -> dict[str, TrunkPort]:
    header = take(rows, r"Ports\s+(.+)")
    if not rows:
        raise ValueError(f"Missing trunk ports: {header[0]}")
    labels = _CONFIGURED if configured else _OPERATIONAL
    heading = (
        "PortName Port_Status Monitor Rx_Mirr Tx_Mirr Monitor_Dir"
        if configured
        else "Link_Status port_state"
    )
    if " ".join(header[1].split()) != heading:
        return _columns(header, rows, labels)
    keys = list(labels.values())[: len(heading.split())]
    ports: dict[str, TrunkPort] = {}
    for row in rows:
        name, *values = row.split()
        if len(values) != len(keys) or (
            configured
            and " " in row[header.start(1) : header[0].index("Port_Status")].strip()
        ):
            name, *values = columns(row, header[0], text=(1,) if configured else ())
        if not any(values[1:] if configured else values):
            raise ValueError(f"Invalid trunk port: {row}")
        entry = TrunkPort()
        for key, value in zip(keys, values, strict=True):
            if populated(value):
                cast(dict, entry)[key] = _port_value(key, value, row)
        insert(ports, port(name, row), entry, row)
    return ports


def _trunk(rows: list[str], *, configured: bool) -> Trunk:
    hw = take(rows, r"Hw Trunk ID:\s*(\d+)")
    entry: dict = {"hw_trunk_id": int(hw[1])}
    labels = (
        {
            "Ports_Configured": "ports_configured",
            "Primary Port Monitored": "primary_port_monitored",
        }
        if configured
        else {
            "Duplex": "duplex",
            "Speed": "speed",
            "Tag": "tag",
            "Priority": "priority",
            "Active Ports": "active_ports",
        }
    )
    while rows and not re.match(r"Ports\s", rows[0]):
        row = take(rows, r"([^:]+):\s*(.+)")
        key = labels.get(row[1])
        if not key:
            raise ValueError(f"Invalid trunk parameter: {row[0]}")
        if not populated(row[2]):
            continue
        value: str | int = row[2]
        if key in {"active_ports", "ports_configured"}:
            value = number(row[2], row[0])
        elif key == "tag":
            value = flag(row[2], row[0])
        insert(entry, key, value, row[0])
    entry["ports"] = _ports(rows, configured=configured)
    return cast(Trunk, entry)


@register(OS.RUCKUS_FASTIRON, "show trunk")
class ShowTrunkParser(BaseParser[ShowTrunkResult, "ShowTrunkResultWithNulls"]):
    """Parse 'show trunk'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTrunkResult:
        """Parse the output of 'show trunk'."""
        result: dict = {}
        for section, rows in blocks(
            lines(output, cls.command), r"(Configured|Operational) trunks:"
        ):
            trunks: dict[str, Trunk] = {}
            for header, body in blocks(rows, r"Trunk ID: (\d+)"):
                entry = _trunk(body, configured=section[1] == "Configured")
                insert(trunks, header[1], entry, header[0])
            insert(result, section[1].lower() + "_trunks", trunks, section[0])
        return cast(ShowTrunkResult, result)
