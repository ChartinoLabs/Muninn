"""Parse IOS-XE show l2protocol-tunnel summary."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fields import add
from ._l2protocol_tunnel import ProtocolName, counters, tunnel_table
from ._lag import interface, present
from ._mpls import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2protocol_tunnel_summary import (
        ShowL2ProtocolTunnelSummaryResultWithNulls,
    )


class TunnelProtocol(TypedDict, total=False):
    """Action and configured thresholds for one protocol."""

    action: str
    shutdown_threshold: int
    drop_threshold: int


class TunnelPort(TypedDict):
    """Port status and the protocols listed under the port."""

    status: NotRequired[str]
    protocols: dict[ProtocolName, TunnelProtocol]


class ShowL2ProtocolTunnelSummaryResult(TypedDict):
    """Encapsulation settings and per-port tunnel actions."""

    cos: NotRequired[int]
    drop_threshold: NotRequired[int]
    interfaces: dict[InterfaceName, TunnelPort]


_HEADER = ("Port Status Protocol Action Shutdown Drop", "Name Threshold Threshold")


def _interfaces(lines: Iterator[tuple[str, list[str]]]) -> dict[str, TunnelPort]:
    interfaces: dict[str, TunnelPort] = {}
    port = None
    for line, values in lines:
        name, status, protocol, action, *limits = values
        if name:
            if not INTERFACE_NAME_RE.fullmatch(name):
                raise ValueError(f"Invalid tunnel interface: {line}")
            port = TunnelPort(protocols={})
            if present(status):
                port["status"] = status
            add(interfaces, interface(name), port, line)
        elif status:
            raise ValueError(f"Unexpected tunnel status: {line}")
        if (
            port is None
            or not re.fullmatch(r"\S+", protocol)
            or not present(protocol)
            or action == "----"
        ):
            raise ValueError(f"Invalid tunnel summary row: {line}")
        fields = counters(line, limits, "shutdown_threshold", "drop_threshold")
        if present(action):
            fields["action"] = action
        add(port["protocols"], protocol, cast(TunnelProtocol, fields), line)
    return interfaces


@register(OS.CISCO_IOSXE, "show l2protocol-tunnel summary")
class ShowL2ProtocolTunnelSummaryParser(
    BaseParser[
        ShowL2ProtocolTunnelSummaryResult, "ShowL2ProtocolTunnelSummaryResultWithNulls"
    ]
):
    """Parse show l2protocol-tunnel summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2ProtocolTunnelSummaryResult:
        """Read global thresholds and grouped protocol rows."""
        cos, settings, lines = tunnel_table(output, _HEADER)
        if (
            len(settings) != 3
            or not settings[1].startswith("Tunnel: ")
            or not settings[2].startswith("Forward: ")
        ):
            raise ValueError(f"Invalid tunnel settings or legend: {settings}")
        threshold = re.fullmatch(
            rf"Drop Threshold for Encapsulated Packets:\s*{NUMBER}", settings[0]
        )
        if not threshold:
            raise ValueError(f"Invalid tunnel drop threshold: {settings[0]}")
        result = ShowL2ProtocolTunnelSummaryResult(interfaces=_interfaces(lines))
        if cos:
            result["cos"] = int(cos)
        if threshold[1]:
            result["drop_threshold"] = int(threshold[1])
        return result
