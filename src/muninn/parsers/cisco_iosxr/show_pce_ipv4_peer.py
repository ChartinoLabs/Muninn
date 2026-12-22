"""Parse IOS-XR show pce ipv4 peer."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    IPV4_ADDRESS_RE,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pce_ipv4_peer import (
        ShowPceIpv4PeerResultWithNulls,
    )

PeerAddress = Annotated[str, SchemaDoc("PCE peer's IPv4 address.")]


class Peer(TypedDict, total=False):
    """PCE peer properties."""

    state: str
    capabilities: list[str]


@register(OS.CISCO_IOSXR, "show pce ipv4 peer")
class ShowPceIpv4PeerParser(
    BaseParser[dict[PeerAddress, Peer], "ShowPceIpv4PeerResultWithNulls"]
):
    """Parse pce ipv4 peer output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[PeerAddress, Peer]:
        """Return structured pce ipv4 peer data."""
        peers: dict[str, Peer] = {}
        entry = None
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line == "PCE's peer database:":
                header = True
            elif line.startswith("Peer address:"):
                address = line.partition(":")[2].strip()
                if not IPV4_ADDRESS_RE.fullmatch(address) or address in peers:
                    raise ValueError("Invalid or duplicate PCE peer")
                entry = peers[address] = Peer()
            elif entry is not None and line.partition(":")[2].strip().lower() not in {
                "-",
                "none",
                "n/a",
            }:
                if m := re.fullmatch(r"State:\s+(.+)", line):
                    entry["state"] = m[1]
                elif m := re.fullmatch(r"Capabilities:\s+(.+)", line):
                    entry["capabilities"] = [v.strip() for v in m[1].split(",")]
        if (not header and not peers) or not all(peers.values()):
            raise ValueError("Missing PCE peer data")
        return peers
