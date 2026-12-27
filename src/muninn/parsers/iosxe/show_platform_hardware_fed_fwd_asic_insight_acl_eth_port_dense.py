"""Parse IOS-XE FED Insight Ethernet port ACL bindings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import (
    AclOid,
    GroupOid,
    combine,
    groups,
    open_table,
)
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, PortOid
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_eth_port_dense import (  # noqa: E501
        ShowFedInsightAclEthPortDenseResultWithNulls,
    )


class Binding(TypedDict):
    """ACL and key profile attached to the port."""

    direction: NotRequired[str]
    acl_group_packet_format: NotRequired[str]
    acl_cookie: NotRequired[str]
    acl_kp_oid: NotRequired[str]
    acl_interface: NotRequired[str]
    acl_plkp_oid: NotRequired[str]
    acl_stage: NotRequired[str]
    acl_label_type: NotRequired[str]


class ShowFedInsightAclEthPortDenseResult(TypedDict):
    """Ethernet port ACL bindings."""

    ports: dict[PortOid, dict[GroupOid, dict[AclOid, Binding]]]


_HEADER = (
    "eth_port_oid direction acl_group_packet_format acl_group_oid "
    "acl_oid_and_cookie acl_kp_oid acl_interface acl_plkp_oid acl_stage "
    "acl_label_type"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_eth_port_dense",
    doc_template=SWITCH_DOC + "acl_eth_port_dense",
)
class ShowFedInsightAclEthPortDenseParser(
    BaseParser[
        ShowFedInsightAclEthPortDenseResult,
        "ShowFedInsightAclEthPortDenseResultWithNulls",
    ]
):
    """Parse FED Insight Ethernet port ACL bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclEthPortDenseResult:
        """Read Ethernet port ACL bindings."""
        result = ShowFedInsightAclEthPortDenseResult(ports={})
        for group in groups(open_table(output, _HEADER), "eth_port_oid"):
            row = combine(group, {"acl_oid_and_cookie": "acl_oid acl_cookie"})
            port = result["ports"].setdefault(row.key("eth_port_oid"), {})
            acls = port.setdefault(row.key("acl_group_oid"), {})
            oid = row.key("acl_oid")
            add(acls, oid, row.entry(Binding), row.line)
        return result
