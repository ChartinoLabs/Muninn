"""Parse IOS-XE Ethernet controller preemption drops output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import bracket_fields, preemption_lines
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_preemption_drops import (  # noqa: E501
        ShowControllersEthernetControllerPreemptionDropsResultWithNulls,
    )


class Counters(TypedDict, total=False):
    """Port Preemption Frame Drops."""

    express_tx_drops: int
    express_rx_drops: int
    preemptable_tx_drops: int
    preemptable_rx_drops: int
    fragment_drops: int


class ShowControllersEthernetControllerPreemptionDropsResult(TypedDict):
    """Port Preemption Frame Drops for one interface."""

    interface: str
    drops: Counters


_LABELS = {
    "Express Tx Drops": "express_tx_drops",
    "Express Rx Drops": "express_rx_drops",
    "Preemptable Tx Drops": "preemptable_tx_drops",
    "Preemptable Rx Drops": "preemptable_rx_drops",
    "Fragment Drops": "fragment_drops",
}


@register(
    OS.CISCO_IOSXE,
    r"show controllers ethernet-controller "
    rf"(?P<interface>{PORT_ARGUMENT}) preemption drops",
    doc_template="show controllers ethernet-controller <interface> preemption drops",
)
class ShowControllersEthernetControllerPreemptionDropsParser(
    BaseParser[
        ShowControllersEthernetControllerPreemptionDropsResult,
        "ShowControllersEthernetControllerPreemptionDropsResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> preemption drops."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowControllersEthernetControllerPreemptionDropsResult:
        """Read preemption drops output."""
        interface, lines = preemption_lines(output, "Port Preemption Frame Drops")
        return ShowControllersEthernetControllerPreemptionDropsResult(
            interface=interface, drops=cast(Counters, bracket_fields(lines, _LABELS))
        )
