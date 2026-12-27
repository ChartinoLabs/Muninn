"""Parse IOS-XE FED Insight Layer 2 ACL attachment circuits."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import combine, groups
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, AcGid, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_l2_acl_attachment_circuits import (  # noqa: E501
        ShowFedInsightAclL2AclAttachmentCircuitsResultWithNulls,
    )


class Circuit(TypedDict):
    """Layer 2 port, VLAN tags, and attached ACLs."""

    l2_ac_cookie: NotRequired[str]
    sysport_gid: NotRequired[str]
    sysport_cookie: NotRequired[str]
    lag_gid: NotRequired[str]
    lag_cookie: NotRequired[str]
    vlan_tag: NotRequired[int]
    vlan_tag_2: NotRequired[int]
    ingress_acl_group_oid: NotRequired[str]
    egress_acl_group_oid: NotRequired[str]
    acl_oid: NotRequired[str]
    acl_cookie: NotRequired[str]


class ShowFedInsightAclL2AclAttachmentCircuitsResult(TypedDict):
    """Layer 2 ACL attachment circuits."""

    circuits: dict[AcGid, Circuit]


_HEADER = (
    "l2_ac_gid l2_ac_cookie sysport_gid sysport_cookie lag_gid lag_cookie vlan_tag "
    "vlan_tag_2 ingress_acl_group_oid egress_acl_group_oid acl_oid_and_cookie"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_l2_acl_attachment_circuits\(\)",
    doc_template=SWITCH_DOC + "acl_l2_acl_attachment_circuits()",
)
class ShowFedInsightAclL2AclAttachmentCircuitsParser(
    BaseParser[
        ShowFedInsightAclL2AclAttachmentCircuitsResult,
        "ShowFedInsightAclL2AclAttachmentCircuitsResultWithNulls",
    ]
):
    """Parse FED Insight Layer 2 ACL attachment circuits."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclL2AclAttachmentCircuitsResult:
        """Read Layer 2 ACL attachment circuits."""
        circuits: dict[str, Circuit] = {}
        for group in groups(rows(output, _HEADER), "l2_ac_gid"):
            row = combine(group, {"acl_oid_and_cookie": "acl_oid acl_cookie"})
            gid = row.key("l2_ac_gid")
            add(circuits, gid, row.entry(Circuit), row.line)
        return {"circuits": circuits}
