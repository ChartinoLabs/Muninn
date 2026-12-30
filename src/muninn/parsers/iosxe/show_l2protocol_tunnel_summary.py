"""Parse IOS-XE show l2protocol-tunnel summary."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._evpn import cells
from ._fields import add
from ._l2protocol_tunnel import ProtocolName, counters, tunnel_lines, tunnel_table
from ._lag import interface, present
from ._mpls import NUMBER
from ._switching_ports import port_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2protocol_tunnel_summary import (
        ShowL2ProtocolTunnelSummaryResultWithNulls,
    )


class TunnelProtocol(TypedDict, total=False):
    """Action and configured thresholds for one protocol."""

    protocol: str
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
_GROUP_HEADER = "Port Protocol Shutdown Drop Status"


def _group_names(line: str) -> list[str]:
    """The protocol, shutdown, and drop columns each print the same order."""
    match = re.fullmatch(r"\(([^()\s]+)\)\s*\(\1\)\s*\(\1\)", line.strip())
    if not match:
        raise ValueError(f"Invalid tunnel protocol heading: {line}")
    names = match[1].split("/")
    if not all(names) or len(set(names)) != len(names):
        raise ValueError(f"Invalid tunnel protocol names: {line}")
    return names


def _group_cells(line: str, starts: list[int], count: int) -> list[str]:
    """Use divider offsets for blanks and slash counts for overflowing columns."""
    row = re.sub(r"(?i)\bn/a\b", "---", line)
    values = cells(row, starts)
    if all(not v or v.count("/") == count - 1 for v in values[2:4]):
        return values
    # A wide interface or threshold can shift the rest of a complete row.
    port, _, rest = row.partition(" ")
    words = re.sub(r"\s*/\s*", "/", rest).split()
    i = next((i for i, word in enumerate(words) if "/" in word), len(words))
    if i + 2 > len(words):
        raise ValueError(f"Invalid tunnel protocol row: {line}")
    return [port, " ".join(words[:i]), words[i], words[i + 1], " ".join(words[i + 2 :])]


def _group(port: TunnelPort, names: list[str], values: list[str], line: str) -> None:
    """Match names against the heading even when one protocol slot is blank."""
    words = values[1].split()
    shutdown, drop = (
        re.split(r"\s*/\s*", value) if value else [""] * len(names)
        for value in values[2:4]
    )
    if len(shutdown) != len(names) or len(drop) != len(names):
        raise ValueError(f"Invalid tunnel threshold count: {line}")
    for name, high, low in zip(names, shutdown, drop, strict=True):
        fields = counters(line, [high, low], "shutdown_threshold", "drop_threshold")
        if words and words[0] == name:
            fields["protocol"] = words.pop(0)
        elif words and not words[0].strip("-"):
            words.pop(0)
        if fields:
            add(port["protocols"], name, cast(TunnelProtocol, fields), line)
    if words:
        raise ValueError(f"Unexpected tunnel protocol: {line}")


def _grouped_interfaces(rows: list[str]) -> dict[str, TunnelPort]:
    """Read the two groups of protocol slots printed for each port."""
    if (
        len(rows) < 5
        or rows[1].split() != ["Threshold", "Threshold"]
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[4])
    ):
        raise ValueError(f"Invalid tunnel table: {rows[:5]}")
    first, second = _group_names(rows[2]), _group_names(rows[3])
    interfaces: dict[str, TunnelPort] = {}
    starts = [m.start() for m in re.finditer("-+", rows[4])]
    if len(starts) != 5:
        raise ValueError(f"Invalid tunnel divider: {rows[4]}")
    data = port_lines(rows[5:], starts[0], starts[1])
    for line in data:
        values = _group_cells(line, starts, len(first))
        if not INTERFACE_NAME_RE.fullmatch(values[0]):
            raise ValueError(f"Invalid tunnel interface row: {line}")
        port = TunnelPort(protocols={})
        if present(values[4]) and values[4].strip("-"):
            port["status"] = values[4]
        _group(port, first, values, line)
        continuation = next(data, None)
        if continuation is None:
            raise ValueError(f"Missing tunnel continuation: {line}")
        more = _group_cells(continuation, starts, len(second))
        if more[0] or more[4]:
            raise ValueError(f"Invalid tunnel continuation: {continuation}")
        _group(port, second, more, continuation)
        add(interfaces, interface(values[0]), port, line)
    return interfaces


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
        cos, rows = tunnel_lines(output)
        threshold = re.fullmatch(
            rf"Drop Threshold for Encapsulated Packets:\s*{NUMBER}",
            rows[0].strip() if rows else "",
        )
        if not threshold:
            raise ValueError(f"Invalid tunnel drop threshold: {rows[:1]}")
        if len(rows) > 1 and " ".join(rows[1].split()) == _GROUP_HEADER:
            interfaces = _grouped_interfaces(rows[1:])
        else:
            legend, lines = tunnel_table(rows[1:], _HEADER)
            if (
                len(legend) != 2
                or not legend[0].startswith("Tunnel: ")
                or not legend[1].startswith("Forward: ")
            ):
                raise ValueError(f"Invalid tunnel legend: {legend}")
            interfaces = _interfaces(lines)
        result = ShowL2ProtocolTunnelSummaryResult(interfaces=interfaces)
        if cos:
            result["cos"] = int(cos)
        if threshold[1]:
            result["drop_threshold"] = int(threshold[1])
        return result
