"""Parse NX-OS 'show lacp neighbor' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import (
    aligned_cells,
    counts,
    insert,
    lines,
    placeholder,
    port_cells,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, LocalInterface
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_lacp_neighbor import ShowLacpNeighborResultWithNulls


class LacpNeighbor(TypedDict, total=False):
    """Partner identity, age, flags, and operational values."""

    system_priority: int
    system_id_mac: str
    port_number: str
    age: int
    flags: str
    port_priority: int
    oper_key: str
    port_state: str


class ShowLacpNeighborResult(TypedDict):
    """Partners by port-channel and local member interface."""

    port_channels: dict[InterfaceName, dict[LocalInterface, LacpNeighbor]]


_HEADERS = {
    "Flags: S - Device is sending Slow LACPDUs F - Device is sending Fast LACPDUs",
    "A - Device is in Active mode P - Device is in Passive mode",
    "Partner Partner Partner",
    "Port System ID Port Number Age Flags",
    "LACP Partner Partner Partner",
    "Port Priority Oper Key Port State",
}


def _partner(line: str) -> tuple[str, LacpNeighbor]:
    name, (system, port, age, flags) = port_cells(line, (12, 35, 51, 63))
    priority, separator, mac = system.partition(",")
    if not separator and not placeholder(system):
        raise ValueError(f"Invalid partner system ID: {line}")
    entry = cast(
        LacpNeighbor, counts(("system_priority", "age"), [priority, age], line)
    )
    if not placeholder(mac):
        entry["system_id_mac"] = mac
    if not placeholder(port):
        entry["port_number"] = port
    if not placeholder(flags):
        entry["flags"] = flags
    return name, entry


def _detail(partner: LacpNeighbor, line: str) -> None:
    priority, key, state = aligned_cells(line, (12, 35, 63))
    if not placeholder(priority):
        if not priority.isdecimal():
            raise ValueError(f"Invalid partner priority: {line}")
        partner["port_priority"] = int(priority)
    if not placeholder(key):
        partner["oper_key"] = key
    if not placeholder(state):
        partner["port_state"] = state


@register(OS.CISCO_NXOS, "show lacp neighbor")
class ShowLacpNeighborParser(
    BaseParser[ShowLacpNeighborResult, "ShowLacpNeighborResultWithNulls"]
):
    """Parse 'show lacp neighbor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLacpNeighborResult:
        """Read the CLI output."""
        channels: dict[str, dict[str, LacpNeighbor]] = {}
        members: dict[str, LacpNeighbor] | None = None
        partner: LacpNeighbor | None = None
        for raw in lines(output, "show lacp neighbor", keep_indent=True):
            line = raw.strip()
            if " ".join(line.split()) in _HEADERS:
                continue
            if heading := re.fullmatch(rf"({INTERFACE_NAME}) neighbors", line):
                members = {}
                channel = canonical_interface_name(heading[1], os=OS.CISCO_NXOS)
                insert(channels, channel, members, line)
                partner = None
            elif line == "Partner's information":
                partner = None
            elif members is not None and re.match(rf"{INTERFACE_NAME}\s+", line):
                name, partner = _partner(line)
                insert(members, name, partner, line)
            elif partner is not None:
                _detail(partner, raw)
                partner = None
            else:
                raise ValueError(f"Invalid LACP partner row: {line}")
        if not channels or not any(channels.values()):
            raise ValueError("Missing LACP partners")
        return {"port_channels": channels}
