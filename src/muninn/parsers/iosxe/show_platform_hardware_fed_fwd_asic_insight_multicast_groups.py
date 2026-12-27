"""Parse IOS-XE FED Insight multicast groups."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    GroupGid,
    counter_data,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_multicast_groups import (  # noqa: E501
        ShowFedInsightMulticastGroupsResultWithNulls,
    )


class Group(TypedDict):
    """Group replication and counters."""

    l2_mcg_cookie: NotRequired[str]
    l3_mcg_cookie: NotRequired[str]
    num_members: NotRequired[int]
    replication_paradigm: NotRequired[str]
    egress_counter_id: NotRequired[str]
    egress_counter_data: NotRequired[list[int]]


class ShowFedInsightMulticastGroupsResult(TypedDict):
    """Multicast groups."""

    groups: dict[GroupGid, Group]


_HEADERS = (
    (
        "l2_mcg_gid l2_mcg_cookie num_members replication_paradigm "
        "egress_counter_id egress_counter_data"
    ),
    (
        "l3_mcg_gid l3_mcg_cookie num_members replication_paradigm "
        "egress_counter_id egress_counter_data"
    ),
)


@register(
    OS.CISCO_IOSXE, SWITCH + r"l2m_groups", doc_template=SWITCH_DOC + "l2m_groups"
)
@register(
    OS.CISCO_IOSXE, SWITCH + r"l3m_groups", doc_template=SWITCH_DOC + "l3m_groups"
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2m_groups\((?P<l2_mcg_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2m_groups(<l2-mcg-gid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l3m_groups\((?P<filter>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l3m_groups(<filter>)",
)
class ShowFedInsightMulticastGroupsParser(
    BaseParser[
        ShowFedInsightMulticastGroupsResult,
        "ShowFedInsightMulticastGroupsResultWithNulls",
    ]
):
    """Parse FED Insight multicast groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightMulticastGroupsResult:
        """Read the reported multicast groups."""
        groups: dict[str, Group] = {}
        for row in rows(output, *_HEADERS):
            gid = row.key("l2_mcg_gid" if "l2_mcg_gid" in row.fields else "l3_mcg_gid")
            group = row.entry(Group, egress_counter_data=counter_data)
            add(groups, gid, group, row.line)
        return {"groups": groups}
