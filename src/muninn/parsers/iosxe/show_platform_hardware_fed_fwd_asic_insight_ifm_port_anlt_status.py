"""Parse IOS-XE FED Insight ANLT port status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, PortOid, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_port_anlt_status import (  # noqa: E501
        ShowFedInsightIfmPortAnltStatusResultWithNulls,
    )


class Port(TypedDict):
    """ANLT port status."""

    port_cookie: NotRequired[str]
    sysport_gid: NotRequired[str]
    sysport_cookie: NotRequired[str]
    serdes: NotRequired[str]
    port_state: NotRequired[str]
    auto_negotiation_enabled: NotRequired[bool | str]
    anlt_mode: NotRequired[str]
    port_speed: NotRequired[float | str]
    fec_mode: NotRequired[str]


class ShowFedInsightIfmPortAnltStatusResult(TypedDict):
    """ANLT port status."""

    ports: dict[PortOid, Port]


_HEADER = (
    "port_oid port_cookie sysport_gid sysport_cookie serdes port_state "
    "auto_negotiation_enabled anlt_mode port_speed fec_mode"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_port_anlt_status\((?P<system_port_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_port_anlt_status(<system-port-gid>)",
)
class ShowFedInsightIfmPortAnltStatusParser(
    BaseParser[
        ShowFedInsightIfmPortAnltStatusResult,
        "ShowFedInsightIfmPortAnltStatusResultWithNulls",
    ]
):
    """Parse FED Insight ANLT port status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmPortAnltStatusResult:
        """Read the reported ANLT port status."""
        ports: dict[str, Port] = {}
        for row in rows(output, _HEADER):
            gid = row.key("port_oid")
            add(ports, gid, row.entry(Port), row.line)
        return {"ports": ports}
