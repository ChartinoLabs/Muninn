"""Parse IOS-XE show ipv6 dhcp-ldra output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import PolicyName
from muninn.parsers.iosxe._fields import add
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp_ldra import ShowIpv6DhcpLdraResultWithNulls


class ShowIpv6DhcpLdraResult(TypedDict):
    """LDRA status and policy targets in printed order."""

    status: str
    policies: NotRequired[dict[PolicyName, list[str]]]


def _targets(line: str) -> list[str]:
    targets = []
    rest = line
    while rest:
        match = re.match(rf"(vlan \d+|{INTERFACE_NAME})(?:\s+|$)", rest)
        if not match:
            raise ValueError(f"Invalid LDRA target: {line}")
        target = match[1]
        if not target.startswith("vlan "):
            target = canonical_interface_name(target, os=OS.CISCO_IOSXE)
        targets.append(target)
        rest = rest[match.end() :]
    return targets


@register(OS.CISCO_IOSXE, "show ipv6 dhcp-ldra")
class ShowIpv6DhcpLdraParser(
    BaseParser[ShowIpv6DhcpLdraResult, "ShowIpv6DhcpLdraResultWithNulls"]
):
    """Parse show ipv6 dhcp-ldra."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpLdraResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        result = ShowIpv6DhcpLdraResult(
            status=lines.expect(r"DHCPv6 LDRA is (.+)\.")[1]
        )
        while lines.next_line:
            row = lines.expect(r"DHCPv6 LDRA policy: (\S+)")
            targets = _targets(lines.expect(r"Target:\s+(.+)")[1])
            while lines.next_line and not lines.next_line.startswith(
                "DHCPv6 LDRA policy:"
            ):
                targets.extend(_targets(lines.rows.popleft()))
            add(result.setdefault("policies", {}), row[1], targets, row[0])
        return result
