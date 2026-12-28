"""Parse detailed IOS-XE IGMP group memberships."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import unfold_flags
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_groups_detail import (
        ShowIpIgmpGroupsDetailResultWithNulls,
    )


class Source(TypedDict):
    """Timers and forwarding state of a group source."""

    uptime: str
    v3_exp: str
    csr_exp: str
    forwarding: str
    flags: list[str]


class Membership(TypedDict):
    """Membership and source filter on one interface."""

    flags: list[str]
    uptime: str
    group_mode: str
    expires: NotRequired[str]
    last_reporter: NotRequired[str]
    sources: NotRequired[dict[SourceAddress, Source]]


class ShowIpIgmpGroupsDetailResult(TypedDict):
    """Memberships by group and interface."""

    groups: dict[GroupAddress, dict[InterfaceName, Membership]]


_HEADER = re.compile(
    rf"Interface: ({INTERFACE_NAME})\nGroup: ({IPV4_ADDRESS})\n"
    r"Flags: ?([^\n]*(?:\n[\w -]+)*)\nUptime: (\S+)\n"
    r"Group mode: (.+?)(?: \(Expires: (\S+)\))?(?:\n|$)"
    rf"(?:Last reporter: ({IPV4_ADDRESS})(?:\n|$))?"
)
_SOURCE = re.compile(rf"({IPV4_ADDRESS}) (\S+) (\S+) (\S+) (\S+) (.+)")


def _sources(table: str) -> dict[str, Source]:
    if table == "Source list is empty":
        return {}
    heading, marker, rows = table.partition(
        "Source Address Uptime v3 Exp CSR Exp Fwd Flags\n"
    )
    if not marker or not heading.startswith("Group source list:"):
        raise ValueError(f"Invalid IGMP source table: {table}")
    sources: dict[str, Source] = {}
    for line in rows.splitlines():
        match = _SOURCE.fullmatch(line)
        if not match or match[1] in sources:
            raise ValueError(f"Invalid or duplicate IGMP source: {line}")
        sources[match[1]] = Source(
            uptime=match[2],
            v3_exp=match[3],
            csr_exp=match[4],
            forwarding=match[5],
            flags=match[6].split(),
        )
    return sources


@register(
    OS.CISCO_IOS,
    rf"show ip igmp groups (?P<group>{IPV4_ADDRESS}) detail",
    doc_template="show ip igmp groups <group> detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip igmp groups (?P<group>{IPV4_ADDRESS}) detail",
    doc_template="show ip igmp groups <group> detail",
)
@register(OS.CISCO_IOS, "show ip igmp groups detail")
@register(OS.CISCO_IOS, r"show ip igmp vrf (?P<vrf>\S+) groups detail")
@register(OS.CISCO_IOSXE, "show ip igmp groups detail")
@register(OS.CISCO_IOSXE, r"show ip igmp vrf (?P<vrf>\S+) groups detail")
class ShowIpIgmpGroupsDetailParser(
    BaseParser[ShowIpIgmpGroupsDetailResult, "ShowIpIgmpGroupsDetailResultWithNulls"]
):
    """Parse show ip igmp groups detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpGroupsDetailResult:
        """Read each interface block after the flag legend."""
        groups: dict[str, dict[str, Membership]] = {}
        text = "\n".join(
            unfold_flags(output, heading="Source Address ", column="Flags")
        )
        for block in re.split(r"(?m)^(?=Interface:)", text)[1:]:
            match = _HEADER.match(block)
            if not match:
                raise ValueError(f"Invalid IGMP membership: {block}")
            interface, group, flags, uptime, mode, expires, reporter = match.groups()
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
            members = groups.setdefault(group, {})
            if name in members:
                raise ValueError(f"Duplicate IGMP membership: {block}")
            members[name] = Membership(
                flags=flags.split(),
                uptime=uptime,
                group_mode=mode,
            )
            if reporter:
                members[name]["last_reporter"] = reporter
            if table := block[match.end() :].strip():
                members[name]["sources"] = _sources(table)
            if expires:
                members[name]["expires"] = expires
        if not groups:
            raise ValueError("No IGMP memberships found")
        return {"groups": groups}
