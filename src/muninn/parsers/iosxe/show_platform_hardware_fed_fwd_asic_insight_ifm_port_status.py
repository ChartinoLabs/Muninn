"""Parse IOS-XE FED Insight system port status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_port_status import (  # noqa: E501
        ShowFedInsightIfmPortStatusResultWithNulls,
    )


SysportGid = Annotated[str, SchemaDoc("System port global ID.")]


class Port(TypedDict):
    """System port status."""

    sysport_cookie: NotRequired[str]
    serdes: NotRequired[str]
    port_type: NotRequired[str]
    status: NotRequired[str]
    mpp_port_id: NotRequired[str]
    rx_fc_mode: NotRequired[str]
    tx_fc_mode: NotRequired[str]
    speed: NotRequired[float | str]
    admin_state: NotRequired[bool | str]
    fec_mode: NotRequired[str]
    loopback_mode: NotRequired[str]
    link_mgmt: NotRequired[bool | str]
    prbs_mode: NotRequired[str]
    mtu: NotRequired[int]
    full_duplex: NotRequired[bool | str]
    auto_neg: NotRequired[bool | str]
    link_state: NotRequired[str]


class ShowFedInsightIfmPortStatusResult(TypedDict):
    """System port status."""

    ports: dict[SysportGid, Port]


_COLUMNS = {
    "sysport": "sysport_gid sysport_cookie serdes",
    "port_type": "port_type",
    "status": "status",
    "mpp_port_id": "mpp_port_id",
    "rx_tx": "rx_fc_mode tx_fc_mode",
    "port_status_info": (
        "speed admin_state fec_mode loopback_mode link_mgmt prbs_mode mtu "
        "full_duplex auto_neg link_state"
    ),
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_port_status\((?P<system_port_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_port_status(<system-port-gid>)",
)
class ShowFedInsightIfmPortStatusParser(
    BaseParser[
        ShowFedInsightIfmPortStatusResult, "ShowFedInsightIfmPortStatusResultWithNulls"
    ]
):
    """Parse FED Insight system port status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmPortStatusResult:
        """Read the reported system port status."""
        ports: dict[str, Port] = {}
        for row in records(output, _COLUMNS, "sysport_gid"):
            gid = row.key("sysport_gid")
            add(ports, gid, row.entry(Port), row.line)
        return {"ports": ports}
