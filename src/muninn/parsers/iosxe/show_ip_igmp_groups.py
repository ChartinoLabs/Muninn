"""Parse IOS-XE show ip igmp groups."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_groups import ShowIpIgmpGroupsResultWithNulls

GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]


class Membership(TypedDict, total=False):
    """Timers, reporter and accounting status for one interface."""

    uptime: str
    expires: str
    last_reporter: str
    group_accounted: str


class ShowIpIgmpGroupsResult(TypedDict):
    """Memberships by group and interface."""

    groups: dict[GroupAddress, dict[InterfaceName, Membership]]


@register(OS.CISCO_IOSXE, "show ip igmp groups")
@register(OS.CISCO_IOSXE, rf"show ip igmp groups (?P<interface>{INTERFACE_NAME})")
@register(OS.CISCO_IOSXE, r"show ip igmp vrf (?P<vrf>\S+) groups")
class ShowIpIgmpGroupsParser(
    BaseParser[ShowIpIgmpGroupsResult, "ShowIpIgmpGroupsResultWithNulls"]
):
    """Parse show ip igmp groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpGroupsResult:
        """Extract show ip igmp groups data."""
        groups: dict[str, dict[str, Membership]] = {}
        for raw in output.splitlines():
            line = raw.strip()
            fields = line.split()
            if not fields or not IPV4_ADDRESS_RE.fullmatch(fields[0]):
                continue
            accounted = fields.pop() if len(fields) == 6 else ""
            group, interface, uptime, expires, reporter = fields
            if not INTERFACE_NAME_RE.fullmatch(interface):
                raise ValueError(f"Invalid IGMP membership: {line}")
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
            membership = Membership()
            if not missing(uptime):
                membership["uptime"] = uptime
            if not missing(expires):
                membership["expires"] = expires
            if not missing(reporter):
                if not IPV4_ADDRESS_RE.fullmatch(reporter):
                    raise ValueError(f"Invalid IGMP reporter: {line}")
                membership["last_reporter"] = reporter
            if not missing(accounted):
                membership["group_accounted"] = accounted
            groups.setdefault(group, {})[name] = membership
        if not groups:
            raise ValueError("No IGMP memberships found")
        return {"groups": groups}
