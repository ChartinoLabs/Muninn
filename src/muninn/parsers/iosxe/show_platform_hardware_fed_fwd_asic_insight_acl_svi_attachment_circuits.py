"""Parse IOS-XE FED Insight SVI ACL group bindings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_svi_attachment_circuits import (  # noqa: E501
        ShowFedInsightAclSviAttachmentCircuitsResultWithNulls,
    )

SviGid = Annotated[str, SchemaDoc("SVI global ID.")]


class Svi(TypedDict):
    """SVI cookie and attached ACL groups."""

    svi_cookie: NotRequired[str]
    ingress_acl_group_oid: NotRequired[str]
    egress_acl_group_oid: NotRequired[str]


class ShowFedInsightAclSviAttachmentCircuitsResult(TypedDict):
    """SVI ACL group bindings."""

    svis: dict[SviGid, Svi]


_HEADER = "svi_gid svi_cookie ingress_acl_group_oid egress_acl_group_oid"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_svi_attachment_circuits",
    doc_template=SWITCH_DOC + "acl_svi_attachment_circuits",
)
class ShowFedInsightAclSviAttachmentCircuitsParser(
    BaseParser[
        ShowFedInsightAclSviAttachmentCircuitsResult,
        "ShowFedInsightAclSviAttachmentCircuitsResultWithNulls",
    ]
):
    """Parse FED Insight SVI ACL group bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclSviAttachmentCircuitsResult:
        """Read SVI ACL group bindings."""
        svis: dict[str, Svi] = {}
        for row in rows(output, _HEADER):
            gid = row.key("svi_gid")
            add(svis, gid, row.entry(Svi), row.line)
        return {"svis": svis}
