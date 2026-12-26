"""Parse IOS-XE show vpdn tunnel pptp all output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._bng import columns, totals
from ._cli import NUMBER
from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vpdn_tunnel_pptp_all import (
        ShowVpdnTunnelPptpAllResultWithNulls,
    )

TunnelId = Annotated[str, SchemaDoc("Local PPTP tunnel ID.")]


class Endpoint(TypedDict):
    """PPTP endpoint with its Internet address and port."""

    tunnel_name: NotRequired[str]
    address: NotRequired[str]
    port: NotRequired[int]


class PptpTunnel(TypedDict):
    """State, endpoints, and counters for one PPTP tunnel."""

    active_sessions: NotRequired[int]
    state: NotRequired[str]
    time_since_change: NotRequired[str]
    remote: NotRequired[Endpoint]
    local: NotRequired[Endpoint]
    vpdn_group: NotRequired[str]
    packets_sent: NotRequired[int]
    packets_received: NotRequired[int]
    bytes_sent: NotRequired[int]
    bytes_received: NotRequired[int]
    last_clearing: NotRequired[str]


class ShowVpdnTunnelPptpAllResult(TypedDict):
    """PPTP summary and detailed tunnels."""

    total_tunnels: NotRequired[int]
    total_sessions: NotRequired[int]
    tunnels: dict[TunnelId, PptpTunnel]


def _endpoint(lines: Lines, name: str) -> Endpoint:
    endpoint = Endpoint()
    if not is_placeholder(name):
        endpoint["tunnel_name"] = name
    if row := lines.take(r"Internet Address (?P<address>.+), port (?P<port>.+)"):
        endpoint.update(cast(Endpoint, columns(row, numbers=("port",))))
    return endpoint


_COUNTERS = (
    rf"(?P<packets_sent>{NUMBER}) packets sent, "
    rf"(?P<packets_received>{NUMBER}) received, "
    rf"(?P<bytes_sent>{NUMBER}) bytes sent, (?P<bytes_received>{NUMBER}) received"
)


def _tunnel(lines: Lines, active: str) -> PptpTunnel:
    data: dict[str, int | str | Endpoint] = {}
    if not is_placeholder(active):
        data["active_sessions"] = int(active)
    if state := lines.take(
        r"Tunnel state is (?P<state>.+), time since change (?P<time_since_change>.+)"
    ):
        data.update(columns(state))
    for side in ("Remote", "Local"):
        if row := lines.take(rf"{side} tunnel name is (.+)"):
            data[side.lower()] = _endpoint(lines, row[1])
    if group := lines.value(r"VPDN group: (.+)"):
        data["vpdn_group"] = group
    if counters := lines.take(_COUNTERS):
        data.update(columns(counters, numbers=tuple(counters.groupdict())))
    if cleared := lines.value(r'Last clearing of "show vpdn" counters (.+)'):
        data["last_clearing"] = cleared
    return cast(PptpTunnel, data)


@register(OS.CISCO_IOSXE, "show vpdn tunnel pptp all")
class ShowVpdnTunnelPptpAllParser(
    BaseParser[ShowVpdnTunnelPptpAllResult, "ShowVpdnTunnelPptpAllResultWithNulls"]
):
    """Parse show vpdn tunnel pptp all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowVpdnTunnelPptpAllResult:
        """Read the reported entries."""
        lines = Lines(output, "show vpdn tunnel pptp all")
        result = cast(ShowVpdnTunnelPptpAllResult, totals(lines, "PPTP Tunnel"))
        tunnels: dict[str, PptpTunnel] = {}
        while lines.rows:
            row = lines.expect(rf"Tunnel id (\d+), ({NUMBER}) active sessions")
            add(tunnels, row[1], _tunnel(lines, row[2]), row[0])
        if not tunnels and result.get("total_tunnels") != 0:
            raise ValueError("Missing PPTP tunnels")
        result["tunnels"] = tunnels
        return result
