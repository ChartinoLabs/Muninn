"""Parse IOS-XE FED Insight source guard and identity ACL definitions."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import (
    AclOid,
    column_values,
    combine,
    groups,
    report,
)
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_definitions import (  # noqa: E501
        ShowFedInsightAclDefinitionsResultWithNulls,
    )


class Definition(TypedDict):
    """Profile identifiers and ordered ACL fields and commands."""

    acl_key_profile_oid: NotRequired[str]
    acl_cmd_profile_oid: NotRequired[str]
    identity_key_p_oid: NotRequired[str]
    acl_p_oid: NotRequired[str]
    acl_match_fields: NotRequired[list[str]]
    acl_commands: NotRequired[list[str]]


class ShowFedInsightAclDefinitionsResult(TypedDict):
    """Source guard and identity ACL definitions."""

    acls: dict[AclOid, Definition]


_GUARD = (
    "acl_oid acl_key_profile_oid acl_match_key_fields acl_cmd_profile_oid acl_commands"
)
_IDENTITY = "acl_oid identity_key_p_oid acl_match_fields acl_p_oid acl_commands"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ip_source_guard_def",
    doc_template=SWITCH_DOC + "ip_source_guard_def",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ip_source_guard_def\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ip_source_guard_def(<devid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_client_definition",
    doc_template=SWITCH_DOC + "sanet_client_definition",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_client_definition\(\)",
    doc_template=SWITCH_DOC + "sanet_client_definition()",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_client_definition\((?P<filterwith>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "sanet_client_definition(<filterwith>)",
)
class ShowFedInsightAclDefinitionsParser(
    BaseParser[
        ShowFedInsightAclDefinitionsResult,
        "ShowFedInsightAclDefinitionsResultWithNulls",
    ]
):
    """Parse FED Insight source guard and identity ACL definitions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclDefinitionsResult:
        """Read source guard and identity ACL definitions."""
        lines = report(output)
        acls: dict[str, Definition] = {}
        for group in groups(table(lines, _GUARD, _IDENTITY), "acl_oid"):
            column = (
                "acl_match_fields"
                if "acl_match_fields" in group[0].fields
                else "acl_match_key_fields"
            )
            fields = column_values(group, column)
            commands = column_values(group, "acl_commands")
            row = combine(group)
            oid = row.key("acl_oid")
            definition = row.entry(Definition)
            if fields:
                definition["acl_match_fields"] = fields
            if commands:
                definition["acl_commands"] = commands
            add(acls, oid, definition, row.line)
        lines.finish()
        return {"acls": acls}
