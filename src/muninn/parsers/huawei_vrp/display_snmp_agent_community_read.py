"""Parse Huawei VRP read and write SNMP community reports."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import blocks, count, fields, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_snmp_agent_community_read import (
        DisplaySnmpAgentCommunityResultWithNulls,
    )

CommunityName = Annotated[str, SchemaDoc("Community name as printed.")]


class Community(TypedDict, total=False):
    """Storage and access settings."""

    storage_type: str
    view_name: str
    group_name: str
    acl: str


class DisplaySnmpAgentCommunityResult(TypedDict):
    """SNMP communities and reported count."""

    communities: dict[CommunityName, Community]
    total: NotRequired[int]


_LABELS = {
    "Storage type": "storage_type",
    "Storage-type": "storage_type",
    "View name": "view_name",
    "Group name": "group_name",
    "Acl": "acl",
}


@register(OS.HUAWEI_VRP, "display snmp-agent community write")
@register(OS.HUAWEI_VRP, "display snmp-agent community read")
class DisplaySnmpAgentCommunityParser(
    BaseParser[
        DisplaySnmpAgentCommunityResult, "DisplaySnmpAgentCommunityResultWithNulls"
    ]
):
    """Parse read and write SNMP community reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> DisplaySnmpAgentCommunityResult:
        """Read access settings by printed community name."""
        rows = lines(output)
        total = re.fullmatch(r"Total number is (\S+)", rows[-1])
        if not total:
            raise ValueError(f"Missing community total: {rows[-1]}")
        entries: dict[str, Community] = {}
        for header, data in blocks(rows[:-1], re.compile(r"Community name:\s*(.+)")):
            entry = cast(Community, fields(data, _LABELS))
            insert(entries, header[1], entry, header[0])
        result = DisplaySnmpAgentCommunityResult(communities=entries)
        if (value := count(total[1], rows[-1])) is not None:
            result["total"] = value
        return result
