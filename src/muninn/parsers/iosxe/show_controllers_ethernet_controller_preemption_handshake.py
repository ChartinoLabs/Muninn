"""Parse IOS-XE Ethernet controller preemption handshake output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import bracket_fields, preemption_lines
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_preemption_handshake import (  # noqa: E501
        ShowControllersEthernetControllerPreemptionHandshakeResultWithNulls,
    )


class Counters(TypedDict, total=False):
    """Handshake frame counters."""

    verify_rx: int
    verify_tx: int
    respond_rx: int
    respond_tx: int


class ShowControllersEthernetControllerPreemptionHandshakeResult(TypedDict):
    """Handshake frame counters for one interface."""

    interface: str
    handshake: Counters


_LABELS = {
    "Verify Rx": "verify_rx",
    "Verify Tx": "verify_tx",
    "Respond Rx": "respond_rx",
    "Respond Tx": "respond_tx",
}


@register(
    OS.CISCO_IOSXE,
    r"show controllers ethernet-controller "
    rf"(?P<interface>{PORT_ARGUMENT}) preemption handshake",
    doc_template="show controllers ethernet-controller <interface> "
    "preemption handshake",
)
class ShowControllersEthernetControllerPreemptionHandshakeParser(
    BaseParser[
        ShowControllersEthernetControllerPreemptionHandshakeResult,
        "ShowControllersEthernetControllerPreemptionHandshakeResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> preemption handshake."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowControllersEthernetControllerPreemptionHandshakeResult:
        """Read preemption handshake output."""
        interface, lines = preemption_lines(output, "Handshake frame counters")
        return ShowControllersEthernetControllerPreemptionHandshakeResult(
            interface=interface,
            handshake=cast(Counters, bracket_fields(lines, _LABELS)),
        )
