"""Parse IOS-XE show ipv6 destination-guard policy output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, policy_name, targets
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_destination_guard_policy import (
        ShowIpv6DestinationGuardPolicyResultWithNulls,
    )


class ShowIpv6DestinationGuardPolicyResult(TypedDict):
    """Destination guard policy settings and applications."""

    policy_name: str
    enforcement: NotRequired[str]
    targets: NotRequired[Targets]


_COMMAND = r"show ipv6 destination-guard policy (?P<policy>[^\s|]+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ipv6 destination-guard policy <policy>",
)
class ShowIpv6DestinationGuardPolicyParser(
    BaseParser[
        ShowIpv6DestinationGuardPolicyResult,
        "ShowIpv6DestinationGuardPolicyResultWithNulls",
    ]
):
    """Parse show ipv6 destination-guard policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DestinationGuardPolicyResult:
        """Read the CLI output."""
        # A full policy column can touch the multiword feature name.
        output = re.sub(r"(?<=\S)(?=Destination Guard\b)", " ", output)
        lines = report_lines(output, _COMMAND)
        name = policy_name(lines, "Destination guard")
        result = ShowIpv6DestinationGuardPolicyResult(policy_name=name)
        if value := lines.value(r"enforcement (.+)"):
            result["enforcement"] = value
        if lines.next_line:
            result["targets"] = targets(lines, name)
        return result
