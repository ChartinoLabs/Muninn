"""Parse IOS-XE FED Insight AN37 port status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, PortOid, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_port_an37_status import (  # noqa: E501
        ShowFedInsightIfmPortAn37StatusResultWithNulls,
    )


class Port(TypedDict):
    """AN37 port status."""

    port_cookie: NotRequired[str]
    sysport_gid: NotRequired[str]
    sysport_cookie: NotRequired[str]
    serdes: NotRequired[str]
    mpp_port_idx: NotRequired[int]
    port_state: NotRequired[str]
    an37_mode: NotRequired[str]
    port_speed: NotRequired[float | str]
    full_duplex: NotRequired[bool | str]
    rx_state: NotRequired[int | str]
    auto_neg_enabled: NotRequired[bool | str]
    an_completed: NotRequired[bool | str]
    link_status: NotRequired[str]
    tx_state: NotRequired[int | str]


class ShowFedInsightIfmPortAn37StatusResult(TypedDict):
    """AN37 port status."""

    ports: dict[PortOid, Port]


_COLUMNS = {
    "port_oid": "port_oid",
    "port_cookie": "port_cookie",
    "sysport_gid": "sysport_gid",
    "sysport_cookie": "sysport_cookie",
    "serdes": "serdes",
    "mpp_port_index": "mpp_port_idx",
    "port_state": "port_state",
    "an37_mode": "an37_mode",
    "port_an37_info": (
        "port_speed full_duplex rx_state auto_neg_enabled an_completed "
        "link_status tx_state"
    ),
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_port_an37_status\((?P<system_port_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_port_an37_status(<system-port-gid>)",
)
class ShowFedInsightIfmPortAn37StatusParser(
    BaseParser[
        ShowFedInsightIfmPortAn37StatusResult,
        "ShowFedInsightIfmPortAn37StatusResultWithNulls",
    ]
):
    """Parse FED Insight AN37 port status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmPortAn37StatusResult:
        """Read the reported AN37 port status."""
        ports: dict[str, Port] = {}
        for row in records(output, _COLUMNS, "port_oid"):
            gid = row.key("port_oid")
            add(ports, gid, row.entry(Port), row.line)
        return {"ports": ports}
