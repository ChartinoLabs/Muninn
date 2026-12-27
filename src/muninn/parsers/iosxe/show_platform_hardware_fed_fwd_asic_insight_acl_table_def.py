"""Parse IOS-XE FED Insight ACL table definitions."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import AclOid, column_values, combine, groups
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_table_def import (  # noqa: E501
        ShowFedInsightAclTableDefResultWithNulls,
    )


class Definition(TypedDict):
    """ACL key profile, ranges, and command profile."""

    acl_cookie: NotRequired[str]
    acl_key_profile_oid: NotRequired[str]
    acl_key_profile_cookie: NotRequired[str]
    acl_match_key_fields: NotRequired[list[str]]
    acl_range_cookie: NotRequired[str]
    acl_range_direction: NotRequired[str]
    acl_range_count: NotRequired[int]
    acl_command_profile_oid: NotRequired[str]
    acl_commands: NotRequired[list[str]]
    source_pcl_info: NotRequired[str]
    destination_pcl_info: NotRequired[str]


class ShowFedInsightAclTableDefResult(TypedDict):
    """ACL table definitions."""

    acls: dict[AclOid, Definition]


_HEADER = (
    "acl_info acl_key_profile acl_match_key_fields range_info "
    "acl_command_profile_oid acl_commands source_pcl_info destination_pcl_info"
)

_LABELS = {
    "acl_info": "acl_oid acl_cookie",
    "acl_key_profile": "acl_key_profile_oid acl_key_profile_cookie",
    "range_info": "acl_range_cookie acl_range_direction acl_range_count",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_table_def\(\)",
    doc_template=SWITCH_DOC + "acl_table_def()",
)
class ShowFedInsightAclTableDefParser(
    BaseParser[
        ShowFedInsightAclTableDefResult, "ShowFedInsightAclTableDefResultWithNulls"
    ]
):
    """Parse FED Insight ACL table definitions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclTableDefResult:
        """Read ACL table definitions."""
        acls: dict[str, Definition] = {}
        for group in groups(rows(output, _HEADER), "acl_info", "acl_oid:"):
            fields = column_values(group, "acl_match_key_fields")
            commands = column_values(group, "acl_commands")
            row = combine(group, _LABELS)
            oid = row.key("acl_oid")
            definition = row.entry(Definition)
            if fields:
                definition["acl_match_key_fields"] = fields
            if commands:
                definition["acl_commands"] = commands
            add(acls, oid, definition, row.line)
        return {"acls": acls}
