"""Parse IOS-XE FED Insight attachment circuit ACL lookups."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import AclOid, GroupOid, open_table
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, AcGid
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_attachment_circuit import (  # noqa: E501
        ShowFedInsightAclAttachmentCircuitResultWithNulls,
    )


class Lookup(TypedDict):
    """ACL attachment and key lookup information."""

    ac_type: NotRequired[str]
    acl_group_packet_format: NotRequired[str]
    direction: NotRequired[str]
    attached_type: NotRequired[str]
    acl_key_profile_oid: NotRequired[str]
    key_lookup_interface: NotRequired[str]
    parallel_lookup_key_oid: NotRequired[str]
    stage: NotRequired[str]


class ShowFedInsightAclAttachmentCircuitResult(TypedDict):
    """Attachment circuit ACL lookups."""

    circuits: dict[AcGid, dict[GroupOid, dict[AclOid, Lookup]]]


_HEADER = (
    "ac_type ac_gid acl_group_packet_format direction attached_type acl_group_oid "
    "acl_oid acl_key_profile_oid key_lookup_interface parallel_lookup_key_oid stage"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_attachment_circuit",
    doc_template=SWITCH_DOC + "acl_attachment_circuit",
)
class ShowFedInsightAclAttachmentCircuitParser(
    BaseParser[
        ShowFedInsightAclAttachmentCircuitResult,
        "ShowFedInsightAclAttachmentCircuitResultWithNulls",
    ]
):
    """Parse FED Insight attachment circuit ACL lookups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclAttachmentCircuitResult:
        """Read attachment circuit ACL lookups."""
        result = ShowFedInsightAclAttachmentCircuitResult(circuits={})
        for row in open_table(output, _HEADER):
            circuit = result["circuits"].setdefault(row.key("ac_gid"), {})
            group = circuit.setdefault(row.key("acl_group_oid"), {})
            oid = row.key("acl_oid")
            add(group, oid, row.entry(Lookup), row.line)
        return result
