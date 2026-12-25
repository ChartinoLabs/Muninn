"""Parse IOS-XE show ipv6 nd routing-proxy output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, targets
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_nd_routing_proxy import (
        ShowIpv6NdRoutingProxyResultWithNulls,
    )


class ShowIpv6NdRoutingProxyResult(TypedDict):
    """Routing Proxy settings and applications."""

    policy_name: str
    proxying: NotRequired[str]
    targets: NotRequired[Targets]


@register(OS.CISCO_IOSXE, "show ipv6 nd routing-proxy")
class ShowIpv6NdRoutingProxyParser(
    BaseParser[ShowIpv6NdRoutingProxyResult, "ShowIpv6NdRoutingProxyResultWithNulls"]
):
    """Parse show ipv6 nd routing-proxy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NdRoutingProxyResult:
        """Read the CLI output."""
        # A full policy column can touch the multiword feature name.
        output = re.sub(r"(?<=\S)(?=Routing Proxy\b)", " ", output)
        lines = report_lines(output, cls.command)
        name = lines.expect(r"Routing Proxy (\S+) configuration:")[1]
        result = ShowIpv6NdRoutingProxyResult(policy_name=name)
        if value := lines.value(r"Proxying (.+)"):
            result["proxying"] = value
        if lines.next_line:
            result["targets"] = targets(lines, name)
        return result
