"""Parse IOS-XE show ipv6 dhcp guard policy output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, policy_name, targets
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp_guard_policy import (
        ShowIpv6DhcpGuardPolicyResultWithNulls,
    )


class ShowIpv6DhcpGuardPolicyResult(TypedDict):
    """DHCP guard settings and applications."""

    policy_name: str
    targets: NotRequired[Targets]
    trusted_port: NotRequired[bool]
    device_role: NotRequired[str]
    max_preference: NotRequired[int]
    min_preference: NotRequired[int]
    source_address_match_access_list: NotRequired[str]
    prefix_list_match_prefix_list: NotRequired[str]


_COMMAND = r"show ipv6 dhcp guard policy (?P<policy_name>\S+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ipv6 dhcp guard policy <policy-name>",
)
class ShowIpv6DhcpGuardPolicyParser(
    BaseParser[ShowIpv6DhcpGuardPolicyResult, "ShowIpv6DhcpGuardPolicyResultWithNulls"]
):
    """Parse show ipv6 dhcp guard policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpGuardPolicyResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        name = policy_name(lines, "Dhcp guard")
        result = ShowIpv6DhcpGuardPolicyResult(policy_name=name)
        if lines.take("Trusted Port"):
            result["trusted_port"] = True
        if role := lines.value(r"Device Role:\s*(.+)"):
            result["device_role"] = role
        if (pref := lines.number(r"Max Preference:\s*(.+)")) is not None:
            result["max_preference"] = pref
        if (pref := lines.number(r"Min Preference:\s*(.+)")) is not None:
            result["min_preference"] = pref
        if acl := lines.value(r"Source Address Match Access List:\s*(.+)"):
            result["source_address_match_access_list"] = acl
        if prefixes := lines.value(r"Prefix List Match Prefix List:\s*(.+)"):
            result["prefix_list_match_prefix_list"] = prefixes
        if lines.next_line:
            result["targets"] = targets(lines, name)
        return result
