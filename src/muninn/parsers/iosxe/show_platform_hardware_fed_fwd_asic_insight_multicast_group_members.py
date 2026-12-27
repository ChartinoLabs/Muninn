"""Parse IOS-XE FED Insight multicast group members."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    GroupGid,
    MemberIndex,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_multicast_group_members import (  # noqa: E501
        ShowFedInsightMulticastGroupMembersResultWithNulls,
    )


class Member(TypedDict):
    """Replication destination and forwarding identifiers."""

    type: NotRequired[str]
    l3_port_type: NotRequired[str]
    l3_port_gid: NotRequired[str]
    l2_dest_type: NotRequired[str]
    l2_dest_gid: NotRequired[str]
    l2_port_type: NotRequired[str]
    l2_port_gid: NotRequired[str]
    l2_mcg_gid: NotRequired[str]
    l2_mcg_member_gid: NotRequired[str]
    l3_mcg_member_gid: NotRequired[str]
    next_hop_gid: NotRequired[str]
    mc_fanout_group_oid: NotRequired[str]
    mc_gre_encap_oid: NotRequired[str]
    stack_port_oid: NotRequired[str]
    sysport_gid: NotRequired[str]


class ShowFedInsightMulticastGroupMembersResult(TypedDict):
    """Multicast group members."""

    members: dict[GroupGid, dict[MemberIndex, Member]]


_HEADERS = (
    (
        "l2_mcg_gid idx type l3_port_type l2_dest_type l2_dest_gid "
        "l2_mcg_member_gid next_hop_gid stack_port_oid sysport_gid"
    ),
    (
        "l3_mcg_gid idx type l3_port_type l2_dest_type l2_dest_gid "
        "l3_mcg_member_gid next_hop_gid stack_port_oid sysport_gid"
    ),
    (
        "l3_mcg_gid idx type l3_port_type l3_port_gid l2_port_type l2_port_gid "
        "l2_mcg_gid l3_mcg_member_gid next_hop_gid mc_fanout_group_oid "
        "mc_gre_encap_oid stack_port_oid sysport_gid"
    ),
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2m_group_members",
    doc_template=SWITCH_DOC + "l2m_group_members",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l3m_group_members",
    doc_template=SWITCH_DOC + "l3m_group_members",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2m_group_members\((?P<l2_mcg_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2m_group_members(<l2-mcg-gid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l3m_group_members\((?P<l3_mcg_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l3m_group_members(<l3-mcg-gid>)",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"l3m_group_members\((?P<l3_mcg_gid>[^()|\s]+)\)",
    doc_template=MODE_DOC + "l3m_group_members(<l3-mcg-gid>)",
)
class ShowFedInsightMulticastGroupMembersParser(
    BaseParser[
        ShowFedInsightMulticastGroupMembersResult,
        "ShowFedInsightMulticastGroupMembersResultWithNulls",
    ]
):
    """Parse FED Insight multicast group members."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightMulticastGroupMembersResult:
        """Read the reported multicast group members."""
        members: dict[str, dict[str, Member]] = {}
        for row in rows(output, *_HEADERS):
            # The extended L3 table also has an L2 destination group.
            gid = row.key("l3_mcg_gid" if "l3_mcg_gid" in row.fields else "l2_mcg_gid")
            group = members.setdefault(gid, {})
            add(group, row.key("idx"), row.entry(Member), row.line)
        return {"members": members}
