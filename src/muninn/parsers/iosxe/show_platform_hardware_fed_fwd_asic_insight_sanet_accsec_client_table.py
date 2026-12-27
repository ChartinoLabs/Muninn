"""Parse IOS-XE FED Insight access security clients and mask types."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import SysportGid, summary_lines
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, table
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import ClientMac
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_sanet_accsec_client_table import (  # noqa: E501
        ShowFedInsightSanetAccsecClientTableResultWithNulls,
    )

MaskType = Annotated[str, SchemaDoc("Mask type abbreviation.")]


class Mask(TypedDict):
    """Field name and mask from the legend."""

    field: str
    mask: NotRequired[str]


class Client(TypedDict):
    """Client classification and policy fields."""

    no: NotRequired[int]
    mask: NotRequired[str]
    client_pid: NotRequired[str]
    client_vlan: NotRequired[int]
    drop: NotRequired[str]
    policy: NotRequired[str]
    ovrd_vlan: NotRequired[str]


class ShowFedInsightSanetAccsecClientTableResult(TypedDict):
    """Access security clients and mask types."""

    ports: dict[SysportGid, dict[ClientMac, dict[VlanId, Client]]]
    mask_types: NotRequired[dict[MaskType, Mask]]


_HEADER = "no mask sysport_gid mac vlan client_pid client_vlan drop policy ovrd_vlan"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_accsec_client_table\(\)",
    doc_template=SWITCH_DOC + "sanet_accsec_client_table()",
)
class ShowFedInsightSanetAccsecClientTableParser(
    BaseParser[
        ShowFedInsightSanetAccsecClientTableResult,
        "ShowFedInsightSanetAccsecClientTableResultWithNulls",
    ]
):
    """Parse FED Insight access security clients and mask types."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightSanetAccsecClientTableResult:
        """Read access security clients and mask types."""
        lines = summary_lines(output)
        result = ShowFedInsightSanetAccsecClientTableResult(ports={})
        for row in table(lines, _HEADER):
            port = result["ports"].setdefault(row.key("sysport_gid"), {})
            vlans = port.setdefault(row.key("mac", MAC_ADDRESS), {})
            vlan = row.key("vlan")
            add(vlans, vlan, row.entry(Client), row.line)
        if not lines.rows:
            return result
        lines.expect("Mask type")
        result["mask_types"] = {}
        while lines.rows:
            mask = lines.expect(rf"(\S+)\s*:\s*(\S+)\s+({CELL})")
            entry = Mask(field=mask[2])
            if not is_placeholder(mask[3]):
                entry["mask"] = mask[3]
            add(result["mask_types"], mask[1], entry, mask[0])
        if not result["mask_types"]:
            raise ValueError("Missing mask types")
        return result
