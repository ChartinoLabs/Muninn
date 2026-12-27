"""Parse IOS-XE FED Insight ACL table statistics."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import AclOid, boolean, combine, groups
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_table_statistics import (  # noqa: E501
        ShowFedInsightAclTableStatisticsResultWithNulls,
    )


class Statistics(TypedDict):
    """Space, ACE count, and application settings."""

    acl_cookie: NotRequired[str]
    ace_count: NotRequired[int]
    max_available_space: NotRequired[int]
    max_position: NotRequired[int]
    app_type: NotRequired[str]
    netflow_profile_id: NotRequired[str]
    is_compressed: NotRequired[bool]


class ShowFedInsightAclTableStatisticsResult(TypedDict):
    """ACL table statistics."""

    acls: dict[AclOid, Statistics]


_HEADER = (
    "acl_oid_and_cookie ace_count max_available_space max_position app_type "
    "netflow_profile_id is_compressed"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_table_statistics\(\)",
    doc_template=SWITCH_DOC + "acl_table_statistics()",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"acl_table_statistics\(\)",
    doc_template=MODE_DOC + "acl_table_statistics()",
)
class ShowFedInsightAclTableStatisticsParser(
    BaseParser[
        ShowFedInsightAclTableStatisticsResult,
        "ShowFedInsightAclTableStatisticsResultWithNulls",
    ]
):
    """Parse FED Insight ACL table statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclTableStatisticsResult:
        """Read ACL table statistics."""
        acls: dict[str, Statistics] = {}
        for group in groups(rows(output, _HEADER), "acl_oid_and_cookie", "acl_oid:"):
            row = combine(group, {"acl_oid_and_cookie": "acl_oid acl_cookie"})
            oid = row.key("acl_oid")
            add(acls, oid, row.entry(Statistics, is_compressed=boolean), row.line)
        return {"acls": acls}
