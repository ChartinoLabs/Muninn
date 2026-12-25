"""Parse IOS-XE show ip igmp snooping groups vlan <vlan> <group> sources."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._igmp_snooping import port_name
from muninn.parsers.iosxe._multicast import (
    CELL,
    aligned_row,
    content_lines,
    counter_pair,
    table_rows,
    unset,
)
from muninn.parsers.iosxe.show_ip_igmp_snooping_groups import (
    Group,
    group_row,
    join_ports,
)
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_groups_vlan_sources import (
        ShowIpIgmpSnoopingGroupsVlanSourcesResultWithNulls,
    )


class Source(TypedDict, total=False):
    """Timers, host filter counts, and ports for a multicast source."""

    expires: str
    uptime: str
    include_hosts: int
    exclude_hosts: int
    ports: list[str]


class Membership(Group):
    """Snooping group and its source table."""

    sources: NotRequired[dict[SourceAddress, Source]]


class ShowIpIgmpSnoopingGroupsVlanSourcesResult(TypedDict):
    """Groups and source information by VLAN."""

    vlans: dict[VlanId, dict[GroupAddress, Membership]]


def _source(line: str, heading: str) -> tuple[str, Source]:
    pattern = rf"({IPV4_ADDRESS})\s+({CELL})\s+({CELL})\s+({CELL})(?:\s+(.+))?"
    match = re.fullmatch(pattern, line)
    if not match or match.start(4) >= heading.index("Port"):
        offsets = [
            0,
            *(heading.index(label) for label in ("Expires", "Uptime", "Inc/Exc")),
        ]
        end = heading.index("Port")
        try:
            row = aligned_row(line[:end], offsets)
        except ValueError as exc:
            raise ValueError(f"Invalid IGMP source: {line}") from exc
        match = re.fullmatch(pattern, (row + " " + line[end:]).rstrip())
    if not match:
        raise ValueError(f"Invalid IGMP source: {line}")
    address, expires, uptime, counts, ports = match.groups()
    inc, exc = counter_pair(counts, line)
    entry = Source()
    if not unset(expires):
        entry["expires"] = expires
    if not unset(uptime):
        entry["uptime"] = uptime
    if inc is not None:
        entry["include_hosts"] = inc
    if exc is not None:
        entry["exclude_hosts"] = exc
    if ports and not unset(ports):
        try:
            entry["ports"] = [port_name(port) for port in re.split(r"[,\s]+", ports)]
        except ValueError as exc:
            raise ValueError(f"Invalid IGMP source ports: {line}") from exc
    return address, entry


@register(
    OS.CISCO_IOSXE,
    rf"show ip igmp snooping groups vlan (?P<vlan>\d+) (?P<group>{IPV4_ADDRESS})"
    r" sources",
    doc_template="show ip igmp snooping groups vlan <vlan> <group> sources",
)
class ShowIpIgmpSnoopingGroupsVlanSourcesParser(
    BaseParser[
        ShowIpIgmpSnoopingGroupsVlanSourcesResult,
        "ShowIpIgmpSnoopingGroupsVlanSourcesResultWithNulls",
    ]
):
    """Parse show ip igmp snooping groups vlan <vlan> <group> sources."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingGroupsVlanSourcesResult:
        """Attach the source table to the selected group."""
        lines = [
            line
            for line in content_lines(join_ports(output))
            if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        if lines and lines[0].startswith("Flags:"):
            lines.pop(0)
        rows = table_rows(lines, "Vlan Group/source Type Version Port List")
        vlan, address, group = group_row(rows[0], lines[0], sources=True)
        membership: Membership = {**group}
        if len(rows) == 1:
            return {"vlans": {vlan: {address: membership}}}
        sources: dict[str, Source] = {}
        for line in table_rows(
            rows[1:], "SourceIP Expires Uptime Inc/Exc Hosts Port List"
        ):
            source, entry = _source(line, rows[1])
            add(sources, source, entry, line)
        membership["sources"] = sources
        return {"vlans": {vlan: {address: membership}}}
