"""Parse IOS-XE MLD route counts."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import add_fields, rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_groups_summary import (
        ShowIpv6MldGroupsSummaryResultWithNulls,
    )


class ShowIpv6MldGroupsSummaryResult(TypedDict, total=False):
    """MLD wildcard and source-specific route counts."""

    star_group: int
    source_group: int


_COUNTS = (
    re.compile(r"No\. of \(\*,G\) routes = (?P<star_group>\S+)"),
    re.compile(r"No\. of \(S,G\) routes = (?P<source_group>\S+)"),
)


@register(OS.CISCO_IOSXE, "show ipv6 mld groups summary")
class ShowIpv6MldGroupsSummaryParser(
    BaseParser[
        ShowIpv6MldGroupsSummaryResult, "ShowIpv6MldGroupsSummaryResultWithNulls"
    ]
):
    """Parse show ipv6 mld groups summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldGroupsSummaryResult:
        """Read each printed route count."""
        counts: dict[str, object] = {}
        for line in rows(output, "MLD Route Summary"):
            add_fields(counts, line, _COUNTS, "star_group", "source_group")
        if not counts:
            raise ValueError("Missing MLD route counts")
        return cast(ShowIpv6MldGroupsSummaryResult, counts)
