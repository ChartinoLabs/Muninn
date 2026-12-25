"""Parse 'show nve peers' on NX-OS."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag

from ._fabric import insert, interface, reported, table_rows

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nve_peers import ShowNvePeersResultWithNulls


class NvePeer(TypedDict):
    """State and learning information for one remote NVE peer."""

    state: NotRequired[str]
    learn_type: NotRequired[str]
    uptime: NotRequired[str]
    router_mac: NotRequired[str]


class ShowNvePeersResult(TypedDict):
    """Peers by local NVE interface and peer address."""

    peers: dict[LocalInterface, dict[NeighborAddress, NvePeer]]


_ROW = re.compile(
    rf"\s*({INTERFACE_NAME})\s+(\S+)\s+(\S+(?: \S+)*?)"
    r"(?:\s+(\S+)(?:\s+(\S+)(?:\s+(\S+))?)?)?"
)


@register(OS.CISCO_NXOS, "show nve peers")
class ShowNvePeersParser(BaseParser[ShowNvePeersResult, "ShowNvePeersResultWithNulls"]):
    """Parse 'show nve peers' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN})

    @classmethod
    def parse(cls, output: str) -> ShowNvePeersResult:
        """Read one peer per row."""
        peers: dict[str, dict[str, NvePeer]] = {}
        for line in table_rows(
            output,
            "Interface Peer-IP State LearnType Uptime Router-Mac",
            ("State", "LearnType", "Uptime", "Router-Mac"),
        ):
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid peer: {line}")
            local, address, state, learn, uptime, mac = match.groups()
            try:
                ip_address(address)
            except ValueError as error:
                raise ValueError(f"Invalid peer: {line}") from error
            entry = NvePeer()
            if reported(state):
                entry["state"] = state
            if learn and reported(learn):
                entry["learn_type"] = learn
            if uptime and reported(uptime):
                entry["uptime"] = uptime
            if mac and reported(mac):
                entry["router_mac"] = mac
            insert(peers.setdefault(interface(local), {}), address, entry, line)
        if not peers:
            raise ValueError("No NVE peers")
        return ShowNvePeersResult(peers=peers)
