"""Parse IOS-XR show rip [vrf <vrf>] interface."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_NAME_RE,
    IPV4_ADDRESS_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rip_interface import ResultWithNulls


class Peer(TypedDict, total=False):
    """RIP peer statistics."""

    uptime_seconds: int
    version: int
    packets_discarded: int
    routes_discarded: int


class Interface(TypedDict, total=False):
    """Per-interface settings and peer information."""

    rip_enabled: str
    out_of_memory_state: str
    broadcast_for_v2: str
    accept_metric_0: str
    send_versions: str
    receive_versions: str
    interface_state: str
    ip_address: str
    metric_cost: int
    split_horizon: str
    poison_reverse: str
    joined_multicast_group: str
    lpts_filter_set: str
    authentication_mode: str
    authentication_keychain: str
    total_packets_received: int
    peers: dict[NeighborAddress, Peer]


class Result(TypedDict):
    """RIP interfaces."""

    interfaces: dict[InterfaceName, Interface]


def _field(iface: Interface, line: str) -> None:
    label, _, value = line.partition(":")
    key = label.lower().rstrip("?").replace(" ", "_").replace("-", "_")
    if (
        key in Interface.__annotations__
        and key != "peers"
        and value.strip().lower() not in {"", "none", "not set", "n/a", "-"}
    ):
        cast(dict[str, object], iface)[key] = (
            int(value)
            if key in {"metric_cost", "total_packets_received"}
            else value.strip()
        )


def _peer(peer: Peer, line: str) -> None:
    if m := re.fullmatch(r"uptime \(sec\): (\d+)\s+version: (\d+)", line):
        peer.update(uptime_seconds=int(m[1]), version=int(m[2]))
    elif m := re.fullmatch(r"packets discarded: (\d+)\s+routes discarded: (\d+)", line):
        peer.update(packets_discarded=int(m[1]), routes_discarded=int(m[2]))


@register(
    OS.CISCO_IOSXR,
    r"show rip(?: vrf (?P<vrf>\S+))? interface",
    doc_template="show rip [vrf <vrf>] interface",
)
class ShowRipInterfaceParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rip [vrf <vrf>] interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        interfaces: dict[str, Interface] = {}
        current = None
        peer = None
        for line in map(str.strip, output.splitlines()):
            if INTERFACE_NAME_RE.fullmatch(line):
                current = interfaces.setdefault(
                    canonical_interface_name(line, os=OS.CISCO_IOSXR), {}
                )
                peer = None
            elif current is not None:
                if IPV4_ADDRESS_RE.fullmatch(line) or re.fullmatch(
                    r"[\da-fA-F]*:[\da-fA-F:.]*:[\da-fA-F:.]+", line
                ):
                    peer = current.setdefault("peers", {}).setdefault(line, {})
                elif peer is not None:
                    _peer(peer, line)
                else:
                    _field(current, line)
        if not interfaces or not all(interfaces.values()):
            raise ValueError("Missing RIP interface data")
        return {"interfaces": interfaces}
