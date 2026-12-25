"""Parse IOS-XE show ipv6 source-guard policy output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, policy_name, targets
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_source_guard_policy import (
        ShowIpv6SourceGuardPolicyResultWithNulls,
    )


class ShowIpv6SourceGuardPolicyResult(TypedDict):
    """IPv6 source guard settings and applications."""

    policy_name: str
    targets: NotRequired[Targets]
    trusted: NotRequired[bool]
    validate_prefix: NotRequired[bool]
    validate_address: NotRequired[bool]
    link_local: NotRequired[str]
    global_autoconf: NotRequired[str]


_COMMAND = r"show ipv6 source-guard policy (?P<policy_name>\S+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ipv6 source-guard policy <policy-name>",
)
class ShowIpv6SourceGuardPolicyParser(
    BaseParser[
        ShowIpv6SourceGuardPolicyResult, "ShowIpv6SourceGuardPolicyResultWithNulls"
    ]
):
    """Parse show ipv6 source-guard policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6SourceGuardPolicyResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        name = policy_name(lines, "Source guard")
        result = ShowIpv6SourceGuardPolicyResult(policy_name=name)
        if lines.take("trusted"):
            result["trusted"] = True
        if lines.take("validate prefix"):
            result["validate_prefix"] = True
        if match := lines.take(r"(NOT )?validate address"):
            result["validate_address"] = not match[1]
        if action := lines.value(r"(\S+) link-local"):
            result["link_local"] = action
        if action := lines.value(r"(\S+) global-autoconf"):
            result["global_autoconf"] = action
        if lines.next_line:
            result["targets"] = targets(lines, name)
        return result
