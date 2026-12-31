"""Parse Ruckus FastIron 'show vlan' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    fields,
    insert,
    lines,
    match_row,
    number,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_vlan import ShowVlanResultWithNulls


class Vlan(TypedDict, total=False):
    """PORT-VLAN settings and membership."""

    name: str
    priority: str
    state: Annotated[str, SchemaDoc("Unlabeled state printed after the priority.")]
    untagged_ports: list[str]
    tagged_ports: list[str]
    mac_vlan_ports: list[str]
    monitoring: str


class ShowVlanResult(TypedDict):
    """Port VLANs by ID and printed capacity."""

    total_port_vlan_entries: int
    maximum_port_vlan_entries: NotRequired[int]
    vlans: dict[VlanId, Vlan]


_HEADER = r"PORT-VLAN (\d+), Name (.*?), Priority (\S+), (.+)"
_PORTS = {
    "Untagged": "untagged_ports",
    "Tagged": "tagged_ports",
    "Mac-Vlan": "mac_vlan_ports",
}


def _membership(entry: dict, row: str) -> None:
    label, value = match_row(r"(Untagged|Tagged|Mac-Vlan) Ports:\s*(.+)", row).groups()
    key = _PORTS[label]
    if value == "None":
        insert(entry, key, [], row)
        return
    group = match_row(r"\((?:U(\d+)/M(\d+)|(LAG))\)\s+(\d+(?:\s+\d+)*)", value)
    prefix = "lg" if group[3] else f"{group[1]}/{group[2]}/"
    if key in entry and not entry[key]:
        raise ValueError(f"Conflicting membership: {row}")
    members = entry.setdefault(key, [])
    for suffix in group[4].split():
        name = port(prefix + suffix, row)
        if name in members:
            raise ValueError(f"Duplicate VLAN member: {row}")
        members.append(name)


def _vlan(header: re.Match[str], rows: list[str]) -> Vlan:
    if not rows:
        raise ValueError(f"Missing VLAN details: {header[0]}")
    name, priority, state = header.groups()[1:]
    entry = fields(
        header[0],
        "name priority state",
        (None if name == "[None]" else name, priority, state),
    )
    for row in rows:
        if monitoring := re.fullmatch(r"Monitoring:\s*(.+)", row):
            if populated(monitoring[1]):
                insert(entry, "monitoring", monitoring[1], row)
        else:
            _membership(entry, row)
    return cast(Vlan, entry)


@register(OS.RUCKUS_FASTIRON, "show vlan")
class ShowVlanParser(BaseParser[ShowVlanResult, "ShowVlanResultWithNulls"]):
    """Parse 'show vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanResult:
        """Parse the output of 'show vlan'."""
        rows = lines(output, cls.command)
        total = take(rows, r"Total PORT-VLAN entries: (\d+)")
        maximum = take(rows, r"Maximum PORT-VLAN entries: (\S+)")
        take(rows, r"Legend: \[Stk=Stack-Id, S=Slot\]")
        vlans: dict[str, Vlan] = {}
        for header, body in blocks(rows, _HEADER):
            insert(vlans, header[1], _vlan(header, body), header[0])
        result = ShowVlanResult(total_port_vlan_entries=int(total[1]), vlans=vlans)
        if populated(maximum[1]):
            result["maximum_port_vlan_entries"] = number(maximum[1], maximum[0])
        return result
