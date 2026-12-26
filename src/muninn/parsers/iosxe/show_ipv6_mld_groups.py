"""Parse IOS-XE IPv6 MLD group memberships."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, fields, table_rows
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_groups import ShowIpv6MldGroupsResultWithNulls


class Membership(TypedDict, total=False):
    """Timers for a connected group on one interface."""

    uptime: str
    expires: str


class ShowIpv6MldGroupsResult(TypedDict):
    """MLD memberships by group and interface."""

    groups: dict[GroupAddress, dict[InterfaceName, Membership]]


_ROW = re.compile(rf"({ADDRESS}) ({INTERFACE_NAME}) (?P<uptime>\S+) (?P<expires>.+)")


@register(
    OS.CISCO_IOSXE,
    rf"show ipv mld vrf (?P<vrf>[^\s|]+) groups (?P<group>{ADDRESS})",
    doc_template="show ipv mld vrf <vrf> groups <group>",
)
@register(OS.CISCO_IOSXE, "show ipv6 mld groups")
class ShowIpv6MldGroupsParser(
    BaseParser[ShowIpv6MldGroupsResult, "ShowIpv6MldGroupsResultWithNulls"]
):
    """Parse show ipv6 mld groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldGroupsResult:
        """Read connected memberships, including multiword expiry states."""
        groups: dict[str, dict[str, Membership]] = {}
        for line in table_rows(
            output,
            "MLD Connected Group Membership",
            "Group Address Interface Uptime Expires",
            key=rf"{ADDRESS}\s+{INTERFACE_NAME}",
            columns=("Uptime", "Expires"),
        ):
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid MLD membership: {line}")
            members = groups.setdefault(match[1], {})
            name = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
            if name in members:
                raise ValueError(f"Duplicate MLD membership: {line}")
            members[name] = cast(Membership, fields(match))
        return {"groups": groups}
