"""Parse HP Comware 'display vlan all' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import blocks, insert, lines, port
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_vlan_all import DisplayVlanAllResultWithNulls


class Vlan(TypedDict, total=False):
    """VLAN properties and tagged and untagged membership."""

    type: str
    route_interface: str
    ipv4_address: str
    ipv4_subnet_mask: str
    description: str
    name: str
    tagged_ports: list[str]
    untagged_ports: list[str]


class DisplayVlanAllResult(TypedDict):
    """VLAN details by VLAN ID."""

    vlans: dict[VlanId, Vlan]


_HEADER = re.compile(r"VLAN ID:\s*(\d+)")
_LABELS = {
    "vlan type": "type",
    "route interface": "route_interface",
    "ipv4 address": "ipv4_address",
    "ip address": "ipv4_address",
    "ipv4 subnet mask": "ipv4_subnet_mask",
    "subnet mask": "ipv4_subnet_mask",
    "description": "description",
    "name": "name",
    "tagged ports": "tagged_ports",
    "untagged ports": "untagged_ports",
}


def _vlan(rows: list[str]) -> Vlan:
    entry: dict = {}
    ports = None
    for row in rows:
        label, sep, value = row.partition(":")
        key = _LABELS.get(" ".join(label.lower().split()))
        if key and sep:
            value = value.strip()
            ports = None
            if key.endswith("_ports") and (
                populated(value) or value.lower() in ("", "none")
            ):
                ports = []
                insert(entry, key, ports, row)
                if populated(value):
                    ports.extend(port(name, row) for name in value.split())
            elif populated(value):
                insert(entry, key, value, row)
        elif ports is not None:
            ports.extend(port(name, row) for name in row.split())
        else:
            raise ValueError(f"Invalid VLAN row: {row}")
    return cast(Vlan, entry)


@register(OS.HP_COMWARE, "display vlan all")
class DisplayVlanAllParser(
    BaseParser[DisplayVlanAllResult, "DisplayVlanAllResultWithNulls"]
):
    """Parse 'display vlan all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayVlanAllResult:
        """Parse the output of 'display vlan all'."""
        vlans: dict[str, Vlan] = {}
        for header, rows in blocks(lines(output), _HEADER):
            if not rows:
                raise ValueError(f"Missing VLAN details: {header[0]}")
            insert(vlans, header[1], _vlan(rows), header[0])
        return {"vlans": vlans}
