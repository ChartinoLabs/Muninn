"""Parse IOS-XE show ipv6 nd raguard policy output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, policy_name, targets
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_nd_raguard_policy import (
        ShowIpv6NdRaguardPolicyResultWithNulls,
    )


class ShowIpv6NdRaguardPolicyResult(TypedDict):
    """Router advertisement guard settings and applications."""

    policy_name: str
    targets: NotRequired[Targets]
    trusted_port: NotRequired[bool]
    device_role: NotRequired[str]
    hop_limit_minimum: NotRequired[int]
    hop_limit_maximum: NotRequired[int]
    managed_config_flag: NotRequired[str]
    other_config_flag: NotRequired[str]
    router_preference_maximum: NotRequired[str]
    match_ra_prefix_list: NotRequired[str]
    match_ipv6_access_list: NotRequired[str]


def _hop_limits(lines: Lines, result: ShowIpv6NdRaguardPolicyResult) -> None:
    if (limit := lines.number(r"hop-limit minimum (.+)")) is not None:
        result["hop_limit_minimum"] = limit
    if (limit := lines.number(r"hop-limit maximum (.+)")) is not None:
        result["hop_limit_maximum"] = limit


_COMMAND = r"show ipv6 nd raguard policy (?P<policy_name>\S+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ipv6 nd raguard policy <policy-name>",
)
class ShowIpv6NdRaguardPolicyParser(
    BaseParser[ShowIpv6NdRaguardPolicyResult, "ShowIpv6NdRaguardPolicyResultWithNulls"]
):
    """Parse show ipv6 nd raguard policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NdRaguardPolicyResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        name = policy_name(lines, "RA guard")
        result = ShowIpv6NdRaguardPolicyResult(policy_name=name)
        if lines.take("trusted-port"):
            result["trusted_port"] = True
        if role := lines.value(r"device-role (.+)"):
            result["device_role"] = role
        _hop_limits(lines, result)
        if flag := lines.value(r"managed-config-flag (.+)"):
            result["managed_config_flag"] = flag
        if flag := lines.value(r"other-config-flag (.+)"):
            result["other_config_flag"] = flag
        if preference := lines.value(r"router-preference maximum (.+)"):
            result["router_preference_maximum"] = preference
        if prefix_list := lines.value(r"match ra prefix-list (.+)"):
            result["match_ra_prefix_list"] = prefix_list
        if acl := lines.value(r"match ipv6 access-list (.+)"):
            result["match_ipv6_access_list"] = acl
        if lines.next_line:
            result["targets"] = targets(lines, name)
        return result
