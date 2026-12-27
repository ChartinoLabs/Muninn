"""Parse IOS-XE FED Insight MAC port error status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, PortOid, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_port_err_status import (  # noqa: E501
        ShowFedInsightIfmPortErrStatusResultWithNulls,
    )


class Port(TypedDict):
    """MAC port error status."""

    port_cookie: NotRequired[str]
    sys_port_gid: NotRequired[str]
    serdes: NotRequired[str]
    speed: NotRequired[float | str]
    mac_port_state: NotRequired[str]
    link_status: NotRequired[bool | str]
    link_fault_status: NotRequired[str]
    high_ber: NotRequired[bool | str]
    pcs_status: NotRequired[bool | str]
    port_signal_ok: NotRequired[bool | str]
    mac_port_link_stt_changed: NotRequired[str]
    auto_neg_enabled: NotRequired[bool | str]
    kr_fec_lock: NotRequired[bool | str]
    pcs_lock: NotRequired[bool | str]
    pcs_an_lock: NotRequired[bool | str]


class ShowFedInsightIfmPortErrStatusResult(TypedDict):
    """MAC port error status."""

    ports: dict[PortOid, Port]


_COLUMNS = {
    "port_oid": "port_oid",
    "port_cookie": "port_cookie",
    "sysport_gid": "sys_port_gid",
    "serdes": "serdes",
    "speed": "speed",
    "mac_port_state": "mac_port_state",
    "port_err_status_info": (
        "link_status link_fault_status high_ber pcs_status port_signal_ok "
        "mac_port_link_stt_changed auto_neg_enabled kr_fec_lock pcs_lock "
        "pcs_an_lock"
    ),
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_port_err_status\((?P<system_port_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_port_err_status(<system-port-gid>)",
)
class ShowFedInsightIfmPortErrStatusParser(
    BaseParser[
        ShowFedInsightIfmPortErrStatusResult,
        "ShowFedInsightIfmPortErrStatusResultWithNulls",
    ]
):
    """Parse FED Insight MAC port error status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmPortErrStatusResult:
        """Read the reported MAC port error status."""
        ports: dict[str, Port] = {}
        for row in records(output, _COLUMNS, "port_oid"):
            gid = row.key("port_oid")
            add(ports, gid, row.entry(Port), row.line)
        return {"ports": ports}
