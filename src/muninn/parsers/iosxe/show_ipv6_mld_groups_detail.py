"""Parse detailed IOS-XE IPv6 MLD memberships."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import (
    ADDRESS,
    absent,
    fields,
    rows,
    table_rows,
)
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_groups_detail import (
        ShowIpv6MldGroupsDetailResultWithNulls,
    )


class Source(TypedDict, total=False):
    """Timers and forwarding state of a group source."""

    uptime: str
    expires: str
    forwarding: str
    flags: list[str]


class Membership(TypedDict):
    """Router and host modes and optional source filter."""

    uptime: NotRequired[str]
    router_mode: NotRequired[str]
    expires: NotRequired[str]
    host_mode: NotRequired[str]
    last_reporter: NotRequired[str]
    sources: NotRequired[dict[SourceAddress, Source]]


class ShowIpv6MldGroupsDetailResult(TypedDict):
    """MLD memberships by group and interface."""

    groups: dict[GroupAddress, dict[InterfaceName, Membership]]


_MEMBER = re.compile(
    rf"Interface: ({INTERFACE_NAME})\nGroup: ({ADDRESS})"
    r"(?:\nUptime: (?P<uptime>\S+))?"
    r"(?:\nRouter mode: (?P<router_mode>\S+)(?: \(Expires: (?P<expires>.+)\))?)?"
    r"(?:\nHost mode: (?P<host_mode>\S+))?"
    r"(?:\nLast reporter: (?P<last_reporter>\S+))?"
    r"(?=\n|$)"
)
_SOURCE = re.compile(
    rf"({ADDRESS}) (?P<uptime>\S+) (?P<expires>\S+) (?P<forwarding>\S+) (.+)"
)


def _sources(table: str) -> dict[str, Source]:
    heading, _, body = table.partition("\n")
    if heading == "Source list is empty":
        if body:
            raise ValueError(f"Unexpected data after empty MLD source list: {body}")
        return {}
    if heading != "Group source list:":
        raise ValueError(f"Invalid MLD source list: {heading}")
    sources: dict[str, Source] = {}
    for line in table_rows(
        table,
        "Group source list:",
        "Source Address Uptime Expires Fwd Flags",
        key=ADDRESS,
        columns=("Uptime", "Expires", "Fwd", "Flags"),
    ):
        match = _SOURCE.fullmatch(line)
        if not match or match[1] in sources:
            raise ValueError(f"Invalid or duplicate MLD source: {line}")
        source = cast(Source, fields(match))
        if not absent(match[5]):
            source["flags"] = match[5].split()
        sources[match[1]] = source
    return sources


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mld vrf (?P<vrf>{VRF_ARGUMENT}) groups detail",
    doc_template="show ipv6 mld vrf <vrf> groups detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mld groups (?P<group>{ADDRESS}) detail",
    doc_template="show ipv6 mld groups <group> detail",
)
@register(OS.CISCO_IOSXE, "show ipv6 mld groups detail")
class ShowIpv6MldGroupsDetailParser(
    BaseParser[ShowIpv6MldGroupsDetailResult, "ShowIpv6MldGroupsDetailResultWithNulls"]
):
    """Parse show ipv6 mld groups detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldGroupsDetailResult:
        """Read each membership and its source table independently."""
        groups: dict[str, dict[str, Membership]] = {}
        lines = rows(output, aligned=True)
        for block in re.split(r"\n(?= *Interface:)", "\n".join(lines)):
            details, heading, body = block.partition("Group source list:")
            details = "\n".join(" ".join(s.split()) for s in details.split("\n"))
            block = details + heading + body
            match = _MEMBER.match(block)
            if not match:
                raise ValueError(f"Invalid MLD membership: {block}")
            members = groups.setdefault(match[2], {})
            name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            if name in members:
                raise ValueError(f"Duplicate MLD membership: {block}")
            entry = cast(Membership, fields(match))
            if table := block[match.end() :].strip():
                entry["sources"] = _sources(table)
            members[name] = entry
        return {"groups": groups}
