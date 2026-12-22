"""Parse IOS-XE show snmp community."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_snmp_community import parse_snmp_community_block
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_community import ShowSnmpCommunityResultWithNulls

AccessList = Annotated[str, SchemaDoc("Access list name or number.")]


class ShowSnmpCommunityResult(TypedDict):
    """Fields reported by show snmp community."""

    active_count: int
    unrestricted_count: int
    access_lists: dict[AccessList, int]


@register(OS.CISCO_IOSXE, r"show snmp community")
class ShowSnmpCommunityParser(
    BaseParser[ShowSnmpCommunityResult, "ShowSnmpCommunityResultWithNulls"]
):
    """Parse show snmp community."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpCommunityResult:
        """Extract structured data from the CLI reply."""
        # Community names, indexes and security names can all be the same secret.
        # Count policy assignments so masking them cannot collapse different rows.
        active = unrestricted = 0
        acls: dict[str, int] = {}
        for block in re.split(r"\n\s*\n", output):
            parsed = parse_snmp_community_block(block)
            if parsed:
                active += 1
                acl = parsed[1].get("access_list")
                if acl:
                    acls[acl] = acls.get(acl, 0) + 1
                else:
                    unrestricted += 1
        if not active:
            msg = "No active SNMP communities found"
            raise ValueError(msg)
        return {
            "active_count": active,
            "unrestricted_count": unrestricted,
            "access_lists": acls,
        }
