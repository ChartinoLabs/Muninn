"""Parse IOS-XE FED Insight ACL group details."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import AclOid, GroupOid
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_group_details import (  # noqa: E501
        ShowFedInsightAclGroupDetailsResultWithNulls,
    )


class Acl(TypedDict):
    """Group member lookup information."""

    acl_group_packet_format: NotRequired[str]
    direction: NotRequired[str]
    acl_key_profile_oid: NotRequired[str]
    key_lookup_interface: NotRequired[str]
    acl_plkp_oid: NotRequired[str]
    stage: NotRequired[str]
    ac_type: NotRequired[str]


class ShowFedInsightAclGroupDetailsResult(TypedDict):
    """ACL group details."""

    groups: dict[GroupOid, dict[AclOid, Acl]]


_HEADER = (
    "acl_group_oid acl_group_packet_format direction acl_oid acl_key_profile_oid "
    "key_lookup_interface acl_plkp_oid stage ac_type"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_group_details",
    doc_template=SWITCH_DOC + "acl_group_details",
)
class ShowFedInsightAclGroupDetailsParser(
    BaseParser[
        ShowFedInsightAclGroupDetailsResult,
        "ShowFedInsightAclGroupDetailsResultWithNulls",
    ]
):
    """Parse FED Insight ACL group details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclGroupDetailsResult:
        """Read ACL group details."""
        result = ShowFedInsightAclGroupDetailsResult(groups={})
        for row in rows(output, _HEADER):
            acls = result["groups"].setdefault(row.key("acl_group_oid"), {})
            oid = row.key("acl_oid")
            add(acls, oid, row.entry(Acl), row.line)
        return result
