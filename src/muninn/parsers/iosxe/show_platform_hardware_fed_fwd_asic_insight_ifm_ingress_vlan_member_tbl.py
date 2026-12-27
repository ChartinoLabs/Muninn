"""Parse IOS-XE FED Insight ingress VLAN membership."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, insight_lines
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_ingress_vlan_member_tbl import (  # noqa: E501
        ShowFedInsightIfmIngressVlanMemberTblResultWithNulls,
    )


AttributeIndex = Annotated[str, SchemaDoc("NPP attribute index.")]


class Membership(TypedDict):
    """STP fields for a VLAN and NPP attribute."""

    stp_learn_type: NotRequired[str]
    stp_state_block: NotRequired[str]


class ShowFedInsightIfmIngressVlanMemberTblResult(TypedDict):
    """Ingress VLAN membership."""

    number_of_entries: NotRequired[int]
    lookup_vlan_id: NotRequired[str]
    lookup_npp_attrib_index: NotRequired[str]
    vlans: dict[VlanId, dict[AttributeIndex, Membership]]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_ingress_vlan_member_tbl\((?P<files>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_ingress_vlan_member_tbl(<files>)",
)
class ShowFedInsightIfmIngressVlanMemberTblParser(
    BaseParser[
        ShowFedInsightIfmIngressVlanMemberTblResult,
        "ShowFedInsightIfmIngressVlanMemberTblResultWithNulls",
    ]
):
    """Parse FED Insight ingress VLAN membership."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmIngressVlanMemberTblResult:
        """Read the reported ingress VLAN membership."""
        lines = insight_lines(output)
        result = ShowFedInsightIfmIngressVlanMemberTblResult(vlans={})
        if (count := lines.take(rf"Number of entries:\s*{NUMBER}")) and count[1]:
            result["number_of_entries"] = int(count[1])
        lookup = lines.take(
            rf"Looking up Ingress Entry for Vlan-Id {NUMBER} NPP-Attrib-Index {NUMBER}:"
        )
        if lookup and lookup[1]:
            result["lookup_vlan_id"] = lookup[1]
        if lookup and lookup[2]:
            result["lookup_npp_attrib_index"] = lookup[2]
        header = lines.expect(
            r"NPP-Attrib-Index\s+VLAN-id\s+STP-Learn-Type\s+STP-State-Block"
        )[0]
        while lines.rows:
            line = lines.rows.popleft()
            index, vlan, learn, block = table_fields(line, header)
            if not index.isdecimal() or not vlan.isdecimal():
                raise ValueError(f"Invalid VLAN membership: {line}")
            entry = Membership()
            if not is_placeholder(learn):
                entry["stp_learn_type"] = learn
            if not is_placeholder(block):
                entry["stp_state_block"] = block
            add(result["vlans"].setdefault(vlan, {}), index, entry, line)
        if not result["vlans"]:
            raise ValueError("Missing VLAN membership rows")
        return result
