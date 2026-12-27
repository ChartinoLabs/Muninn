"""Parse IOS-XE FED Insight attachment circuit status by type and global ID."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, AcGid, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_attachment_circuit_status import (  # noqa: E501
        ShowFedInsightL2AttachmentCircuitStatusResultWithNulls,
    )


CircuitType = Annotated[str, SchemaDoc("Attachment circuit type.")]


class Circuit(TypedDict):
    """Switch and port bindings for an AC or SVI."""

    ac_cookie: NotRequired[str]
    switch_gid: NotRequired[str]
    switch_cookie: NotRequired[str]
    vlan_tag: NotRequired[int]
    vlan_tag2: NotRequired[int]
    eth_port_oid: NotRequired[str]
    sysport_gid: NotRequired[str]
    sysport_cookie: NotRequired[str]
    lag_gid: NotRequired[str]
    lag_cookie: NotRequired[str]


class ShowFedInsightL2AttachmentCircuitStatusResult(TypedDict):
    """Attachment circuit status by type and global ID."""

    circuits: dict[CircuitType, dict[AcGid, Circuit]]


_COLUMNS = {
    "ac_info": "ac_type ac_gid ac_cookie svi_gid",
    "switch_info": "switch_gid switch_cookie",
    "eth_logical_port_info": "vlan_tag vlan_tag2 eth_port_oid",
    "eth_port_info": "sysport_gid sysport_cookie lag_gid lag_cookie",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_attachment_circuit_status\(\)",
    doc_template=SWITCH_DOC + "l2_attachment_circuit_status()",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_attachment_circuit_status\((?P<lag_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_attachment_circuit_status(<lag-gid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_switch_attachment_circuits\((?P<l2_ac_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_switch_attachment_circuits(<l2-ac-gid>)",
)
class ShowFedInsightL2AttachmentCircuitStatusParser(
    BaseParser[
        ShowFedInsightL2AttachmentCircuitStatusResult,
        "ShowFedInsightL2AttachmentCircuitStatusResultWithNulls",
    ]
):
    """Parse FED Insight attachment circuit status by type and global ID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2AttachmentCircuitStatusResult:
        """Read the reported attachment circuit status by type and global ID."""
        circuits: dict[str, dict[str, Circuit]] = {}
        for row in records(output, _COLUMNS, "ac_type"):
            by_type = circuits.setdefault(row.key("ac_type", r"\S+"), {})
            gid = row.key("svi_gid" if "svi_gid" in row.fields else "ac_gid")
            add(by_type, gid, row.entry(Circuit), row.line)
        return {"circuits": circuits}
