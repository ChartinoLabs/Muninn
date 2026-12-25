"""Parse IOS-XE show ip igmp snooping groups vlan <vlan> <group> hosts."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import (
    CELL,
    aligned_row,
    content_lines,
    counter,
    table_rows,
    unset,
)
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import GroupAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_groups_vlan_hosts import (
        ShowIpIgmpSnoopingGroupsVlanHostsResultWithNulls,
    )

HostAddress = Annotated[str, SchemaDoc("Host MAC or IP address.")]


class Host(TypedDict, total=False):
    """Filter mode, timers, and number of sources."""

    filter_mode: str
    expires: str
    uptime: str
    source_count: int


class Membership(TypedDict):
    """Group version and hosts."""

    version: NotRequired[str]
    hosts: dict[HostAddress, Host]


class ShowIpIgmpSnoopingGroupsVlanHostsResult(TypedDict):
    """Host information by IGMP group address."""

    groups: dict[GroupAddress, Membership]


def _host(line: str, heading: str) -> tuple[str, Host]:
    if len(re.findall(CELL, line)) < 5:
        offsets = [
            0,
            *(heading.index(label) for label in ("Filter", "Expires", "Uptime", "#")),
        ]
        row = aligned_row(line, offsets)
    else:
        row = line
    match = re.fullmatch(
        rf"({IPV4_ADDRESS}|{MAC_ADDRESS})\s+({CELL})\s+({CELL})\s+({CELL})\s+({CELL})",
        row,
    )
    if not match:
        raise ValueError(f"Invalid IGMP host: {line}")
    address, mode, expires, uptime, sources = match.groups()
    entry = Host()
    if not unset(mode):
        entry["filter_mode"] = mode
    if not unset(expires):
        entry["expires"] = expires
    if not unset(uptime):
        entry["uptime"] = uptime
    if (count := counter(sources, line)) is not None:
        entry["source_count"] = count
    return address, entry


@register(
    OS.CISCO_IOSXE,
    rf"show ip igmp snooping groups vlan (?P<vlan>\d+) (?P<group>{IPV4_ADDRESS}) hosts",
    doc_template="show ip igmp snooping groups vlan <vlan> <group> hosts",
)
class ShowIpIgmpSnoopingGroupsVlanHostsParser(
    BaseParser[
        ShowIpIgmpSnoopingGroupsVlanHostsResult,
        "ShowIpIgmpSnoopingGroupsVlanHostsResultWithNulls",
    ]
):
    """Parse show ip igmp snooping groups vlan <vlan> <group> hosts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingGroupsVlanHostsResult:
        """Read the host table after the timer legend."""
        lines = [
            line
            for line in content_lines(output)
            if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        header = lines.pop(0) if lines else ""
        group = re.fullmatch(
            rf"({IPV4_ADDRESS}) host information for group(?: (.+))?", header
        )
        if not group:
            raise ValueError(f"Invalid IGMP host heading: {header}")
        if (
            lines
            and lines[0]
            == "Timers: Expired hosts are deleted on next IGMP General Query"
        ):
            lines.pop(0)
        hosts: dict[str, Host] = {}
        for line in table_rows(
            lines, "Host (MAC/IP) Filter mode Expires Uptime # Sources"
        ):
            address, host = _host(line, lines[0])
            add(hosts, address, host, line)
        membership = Membership(hosts=hosts)
        if group[2] and not unset(group[2]):
            membership["version"] = group[2]
        return {"groups": {group[1]: membership}}
