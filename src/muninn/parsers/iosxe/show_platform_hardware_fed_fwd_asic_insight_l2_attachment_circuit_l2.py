"""Parse IOS-XE FED Insight Layer 2 circuit ACL settings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, AcGid, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_attachment_circuit_l2 import (  # noqa: E501
        ShowFedInsightL2AttachmentCircuitL2ResultWithNulls,
    )


class Circuit(TypedDict):
    """Layer 2 circuit ACL settings."""

    l2_ac_cookie: NotRequired[str]
    vlan_tag: NotRequired[int]
    eth_port_oid: NotRequired[str]
    sysport_gid: NotRequired[str]
    sysport_cookie: NotRequired[str]
    lag_gid: NotRequired[str]
    lag_cookie: NotRequired[str]
    ing_acl: NotRequired[bool | str]
    eg_acl: NotRequired[bool | str]


class ShowFedInsightL2AttachmentCircuitL2Result(TypedDict):
    """Layer 2 circuit ACL settings."""

    circuits: dict[AcGid, Circuit]


_COLUMNS = {
    "ac_info": "l2_ac_gid l2_ac_cookie",
    "switch_info": "",
    "eth_logical_port_info": "vlan_tag eth_port_oid",
    "eth_port_info": "sysport_gid sysport_cookie lag_gid lag_cookie",
    "acl_info": "ing_acl eg_acl",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_attachment_circuit_l2\((?P<port_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_attachment_circuit_l2(<port-gid>)",
)
class ShowFedInsightL2AttachmentCircuitL2Parser(
    BaseParser[
        ShowFedInsightL2AttachmentCircuitL2Result,
        "ShowFedInsightL2AttachmentCircuitL2ResultWithNulls",
    ]
):
    """Parse FED Insight Layer 2 circuit ACL settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2AttachmentCircuitL2Result:
        """Read the reported Layer 2 circuit ACL settings."""
        circuits: dict[str, Circuit] = {}
        for row in records(output, _COLUMNS, "l2_ac_gid"):
            gid = row.key("l2_ac_gid")
            add(circuits, gid, row.entry(Circuit), row.line)
        return {"circuits": circuits}
