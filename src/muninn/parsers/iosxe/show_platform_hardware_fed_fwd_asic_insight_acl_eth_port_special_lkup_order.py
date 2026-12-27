"""Parse IOS-XE FED Insight Ethernet ACL lookup order."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import combine, groups
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    PortOid,
    Row,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_eth_port_special_lkup_order import (  # noqa: E501
        ShowFedInsightAclEthPortSpecialLkupOrderResultWithNulls,
    )

KeyProfileOid = Annotated[str, SchemaDoc("ACL key profile object ID.")]


class Lookup(TypedDict):
    """Lookup in printed order."""

    acl_plkp_oid: NotRequired[str]
    acl_interface: NotRequired[str]
    acl_stage: NotRequired[str]
    acl_label_type: NotRequired[str]


class Port(TypedDict):
    """Underlay port and ACL lookup order."""

    eth_port_underlay_type: NotRequired[str]
    underlay_port_gid: NotRequired[str]
    acl_direction: NotRequired[str]
    acl_packet_format: NotRequired[str]
    lookups: dict[KeyProfileOid, Lookup]


class ShowFedInsightAclEthPortSpecialLkupOrderResult(TypedDict):
    """Ethernet ACL lookup order."""

    ports: dict[PortOid, Port]


_HEADER = (
    "eth_port_oid eth_port_underlay_type underlay_port_gid acl_direction "
    "acl_packet_format acl_plkp_oid acl_kp_oid acl_interface acl_stage "
    "acl_label_type"
)
_LOOKUP = ("acl_plkp_oid", "acl_interface", "acl_stage", "acl_label_type")


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_eth_port_special_lkup_order",
    doc_template=SWITCH_DOC + "acl_eth_port_special_lkup_order",
)
class ShowFedInsightAclEthPortSpecialLkupOrderParser(
    BaseParser[
        ShowFedInsightAclEthPortSpecialLkupOrderResult,
        "ShowFedInsightAclEthPortSpecialLkupOrderResultWithNulls",
    ]
):
    """Parse FED Insight Ethernet ACL lookup order."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclEthPortSpecialLkupOrderResult:
        """Read Ethernet ACL lookup order."""
        ports: dict[str, Port] = {}
        for group in groups(rows(output, _HEADER), "eth_port_oid"):
            first = group[0]
            oid = first.key("eth_port_oid")
            lookups: dict[str, Lookup] = {}
            for row in group:
                kp = row.key("acl_kp_oid")
                lookup = Row(row.line, {name: row.fields.pop(name) for name in _LOOKUP})
                add(lookups, kp, lookup.entry(Lookup), row.line)
            port = combine(group).entry(Port)
            port["lookups"] = lookups
            add(ports, oid, port, first.line)
        return {"ports": ports}
