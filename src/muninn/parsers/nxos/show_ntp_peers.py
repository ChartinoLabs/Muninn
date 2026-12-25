"""Parse NX-OS 'show ntp peers' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ntp_peers import ShowNtpPeersResultWithNulls

PeerAddress = Annotated[str, SchemaDoc("NTP peer IP address.")]


class NtpPeer(TypedDict):
    """Role and configuration status of a peer."""

    type: str
    status: NotRequired[str]


class ShowNtpPeersResult(TypedDict):
    """NTP peers by IP address."""

    peers: dict[PeerAddress, NtpPeer]


@register(OS.CISCO_NXOS, "show ntp peers")
class ShowNtpPeersParser(BaseParser[ShowNtpPeersResult, "ShowNtpPeersResultWithNulls"]):
    """Parse 'show ntp peers'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpPeersResult:
        """Read the CLI output."""
        peers: dict[str, NtpPeer] = {}
        for line in lines(output, r"show ntp peers"):
            if " ".join(line.split()) == "Peer IP Address Serv/Peer":
                continue
            match = re.fullmatch(rf"({IPV4_ADDRESS})\s+(\S+)(?:\s+\((.+)\))?", line)
            if not match:
                raise ValueError(f"Invalid NTP peer: {line}")
            entry: NtpPeer = {"type": match[2]}
            if match[3] and not placeholder(match[3]):
                entry["status"] = match[3]
            insert(peers, match[1], entry, line)
        if not peers:
            raise ValueError("No NTP peers found")
        return {"peers": peers}
