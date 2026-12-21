"""Parser for 'show rpl route-policy brief' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rpl_route_policy_brief import (
        ShowRplRoutePolicyBriefResultWithNulls,
    )


class ShowRplRoutePolicyBriefResult(TypedDict):
    """Schema for 'show rpl route-policy brief' parsed output.

    Attributes:
        policies: Route policy names, in the order listed.
    """

    policies: list[str]


# The timestamp line ("Thu Dec 17 14:24:34.863 EST") and the listing title.
_SKIP_RE = re.compile(
    r"^(?:Summary Listing for all Route Policy objects"
    r"|\w{3} \w{3} +\d+ \d+:\d+:\d+(?:\.\d+)? \S+)$"
)


@register(OS.CISCO_IOSXR, "show rpl route-policy brief")
class ShowRplRoutePolicyBriefParser(
    BaseParser[ShowRplRoutePolicyBriefResult, "ShowRplRoutePolicyBriefResultWithNulls"]
):
    """Parser for 'show rpl route-policy brief' on Cisco IOS-XR.

    Example output:
        Summary Listing for all Route Policy objects

        FILTER-AS-PATH
        SET-PREFERENCE
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRplRoutePolicyBriefResult:
        """Parse 'show rpl route-policy brief' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            The route policy names.

        Raises:
            ValueError: If no route policy is listed.
        """
        policies = [
            line
            for line in map(str.strip, output.splitlines())
            if line and not _SKIP_RE.match(line) and " " not in line
        ]
        if not policies:
            msg = "No route policies found in output"
            raise ValueError(msg)
        return {"policies": policies}
