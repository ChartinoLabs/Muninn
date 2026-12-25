"""Parse IOS-XE show ipv6 nd ra nat64-prefix output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6
from muninn.parsers.iosxe._fhs import NUMBER, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_nd_ra_nat64_prefix import (
        ShowIpv6NdRaNat64PrefixResultWithNulls,
    )


class Advertisement(TypedDict):
    """NAT64 prefix lifetime on one advertising interface."""

    lifetime: NotRequired[int]


class ShowIpv6NdRaNat64PrefixResult(TypedDict):
    """Interfaces advertising each NAT64 prefix."""

    prefixes: dict[Prefix, dict[InterfaceName, Advertisement]]


@register(OS.CISCO_IOSXE, "show ipv6 nd ra nat64-prefix")
class ShowIpv6NdRaNat64PrefixParser(
    BaseParser[ShowIpv6NdRaNat64PrefixResult, "ShowIpv6NdRaNat64PrefixResultWithNulls"]
):
    """Parse show ipv6 nd ra nat64-prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NdRaNat64PrefixResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        result = ShowIpv6NdRaNat64PrefixResult(prefixes={})
        while lines.next_line:
            row = lines.expect(rf"({IPV6})\s+(/\d+)\s+({NUMBER})\s+({INTERFACE_NAME})")
            interfaces = result["prefixes"].setdefault(row[1] + row[2], {})
            name = canonical_interface_name(row[4], os=OS.CISCO_IOSXE)
            entry = Advertisement()
            if row[3].isdecimal():
                entry["lifetime"] = int(row[3])
            add(interfaces, name, entry, row[0])
        return result
