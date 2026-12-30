"""Parse IOS-XE show l2protocol-tunnel interface <interface>."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fields import add
from ._l2protocol_tunnel import ProtocolName, counters, tunnel_lines, tunnel_table
from ._lag import interface, present
from ._switching_ports import PORT_ARGUMENT

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2protocol_tunnel_interface import (
        ShowL2ProtocolTunnelInterfaceResultWithNulls,
    )


class ProtocolCounters(TypedDict, total=False):
    """Thresholds and packet counters for one protocol."""

    shutdown_threshold: int
    drop_threshold: int
    encaps_counter: int
    decaps_counter: int
    drop_counter: int


class TunnelPort(TypedDict):
    """Per-protocol counters on one interface."""

    protocols: dict[ProtocolName, ProtocolCounters]


class ShowL2ProtocolTunnelInterfaceResult(TypedDict):
    """Encapsulation COS and traffic counters."""

    cos: NotRequired[int]
    interfaces: dict[InterfaceName, TunnelPort]


_HEADER = (
    "Port Protocol Shutdown Drop Encaps Decaps Drop",
    "Threshold Threshold Counter Counter Counter",
)
_COUNTERS = (
    "shutdown_threshold",
    "drop_threshold",
    "encaps_counter",
    "decaps_counter",
    "drop_counter",
)


@register(
    OS.CISCO_IOSXE,
    rf"show l2protocol-tunnel interface (?P<interface>{PORT_ARGUMENT})",
    doc_template="show l2protocol-tunnel interface <interface>",
)
class ShowL2ProtocolTunnelInterfaceParser(
    BaseParser[
        ShowL2ProtocolTunnelInterfaceResult,
        "ShowL2ProtocolTunnelInterfaceResultWithNulls",
    ]
):
    """Parse show l2protocol-tunnel interface <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2ProtocolTunnelInterfaceResult:
        """Read counters for the named port and its continuation rows."""
        cos, rows = tunnel_lines(output)
        extra, lines = tunnel_table(rows, _HEADER)
        if extra:
            raise ValueError(f"Unexpected tunnel settings: {extra}")
        interfaces: dict[str, TunnelPort] = {}
        port = None
        for line, values in lines:
            name, protocol, *values = values
            if name:
                if not INTERFACE_NAME_RE.fullmatch(name):
                    raise ValueError(f"Invalid tunnel interface: {line}")
                port = TunnelPort(protocols={})
                add(interfaces, interface(name), port, line)
            if port is None or not present(protocol) or " " in protocol:
                raise ValueError(f"Invalid tunnel counter row: {line}")
            fields = counters(line, values, *_COUNTERS)
            add(port["protocols"], protocol, cast(ProtocolCounters, fields), line)
        if not interfaces:
            raise ValueError("Missing tunnel interface counters")
        result = ShowL2ProtocolTunnelInterfaceResult(interfaces=interfaces)
        if cos:
            result["cos"] = int(cos)
        return result
