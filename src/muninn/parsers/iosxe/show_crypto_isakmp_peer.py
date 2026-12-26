"""Parse IOS-XE `show crypto isakmp peer` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import PLACEHOLDER
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_isakmp_peer import (
        ShowCryptoIsakmpPeerResultWithNulls,
    )


PeerAddress = Annotated[str, SchemaDoc("Remote ISAKMP peer IP address.")]
LocalAddress = Annotated[str, SchemaDoc("Local ISAKMP endpoint IP address.")]
PeerPort = Annotated[str, SchemaDoc("Remote port label in the peer header.")]


class Peer(TypedDict):
    """ISAKMP endpoint and phase one identity."""

    port: NotRequired[int]
    phase1_id: NotRequired[str]


class ShowCryptoIsakmpPeerResult(TypedDict):
    """Peer addresses grouped by local endpoint and remote port."""

    peers: dict[PeerAddress, dict[LocalAddress, dict[PeerPort, Peer]]]


_COMMAND = rf"show crypto isakmp peer (?P<peer>{IPV4_ADDRESS})"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show crypto isakmp peer <peer>",
)
class ShowCryptoIsakmpPeerParser(
    BaseParser[ShowCryptoIsakmpPeerResult, "ShowCryptoIsakmpPeerResultWithNulls"]
):
    """Read show crypto isakmp peer output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIsakmpPeerResult:
        """Parse the CLI output."""
        lines = report_lines(output, _COMMAND)
        result = ShowCryptoIsakmpPeerResult(peers={})
        while lines.rows:
            header = lines.expect(
                rf"Peer:\s+(\S+)\s+Port:\s+(\d+|{PLACEHOLDER})\s+Local:\s+(\S+)"
            )
            entry = Peer()
            if header[2].isdecimal():
                entry["port"] = int(header[2])
            if identity := lines.value(r"Phase1 id:\s+(.+)"):
                entry["phase1_id"] = identity
            ports = result["peers"].setdefault(header[1], {}).setdefault(header[3], {})
            add(ports, header[2], entry, header[0])
        return result
