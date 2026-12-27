"""Parse IOS-XE FED Insight SerDes lanes by port."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, PortOid, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_port_serdes_status import (  # noqa: E501
        ShowFedInsightIfmPortSerdesStatusResultWithNulls,
    )


LaneIndex = Annotated[str, SchemaDoc("SerDes lane number.")]


class Lane(TypedDict):
    """SerDes readiness and signal measurements."""

    port_cookie: NotRequired[str]
    sysport_gid: NotRequired[str]
    serdes: NotRequired[str]
    speed: NotRequired[float | str]
    serdes_speed: NotRequired[float | str]
    serdes_tx_ready: NotRequired[bool | str]
    serdes_rx_ready: NotRequired[bool | str]
    signal_strength_type: NotRequired[str]
    signal_strength_val: NotRequired[float]
    rx_ffe_taps: NotRequired[str]
    signal_ok: NotRequired[bool | str]


class ShowFedInsightIfmPortSerdesStatusResult(TypedDict):
    """SerDes lanes by port."""

    ports: dict[PortOid, dict[LaneIndex, Lane]]


_COLUMNS = {
    "port_oid": "port_oid",
    "port_cookie": "port_cookie",
    "sysport_gid": "sysport_gid",
    "serdes": "serdes",
    "lane": (
        "speed serdes_speed serdes_tx_ready serdes_rx_ready "
        "signal_strength_type signal_strength_val rx_ffe_taps lane signal_ok"
    ),
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_port_serdes_status\((?P<system_port_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_port_serdes_status(<system-port-gid>)",
)
class ShowFedInsightIfmPortSerdesStatusParser(
    BaseParser[
        ShowFedInsightIfmPortSerdesStatusResult,
        "ShowFedInsightIfmPortSerdesStatusResultWithNulls",
    ]
):
    """Parse FED Insight SerDes lanes by port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmPortSerdesStatusResult:
        """Read the reported SerDes lanes by port."""
        ports: dict[str, dict[str, Lane]] = {}
        for row in records(output, _COLUMNS, "port_oid"):
            lanes = ports.setdefault(row.key("port_oid"), {})
            add(lanes, row.key("lane"), row.entry(Lane), row.line)
        return {"ports": ports}
