"""IOS-XE GDOI rekey association status."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_rekey_sa import RekeyResultWithNulls

DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
ConnectionId = Annotated[str, SchemaDoc("GDOI rekey connection ID.")]


class RekeyConnection(TypedDict):
    """One rekey security association."""

    status: Annotated[str, SchemaDoc("Status of the rekey security association.")]


class RekeyPeer(TypedDict):
    """Rekey associations for one source and destination pair."""

    connections: dict[ConnectionId, RekeyConnection]


class RekeyResult(TypedDict):
    """Rekey associations grouped by source and destination address."""

    peers: dict[SourceAddress, dict[DestinationAddress, RekeyPeer]]


@register(OS.CISCO_IOSXE, "show crypto gdoi rekey sa")
class ShowCryptoGdoiRekeySaParser(BaseParser[RekeyResult, "RekeyResultWithNulls"]):
    """Parse IOS-XE `show crypto gdoi rekey sa`."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> RekeyResult:
        """Keep each pair's connections in the order shown by the device."""
        peers: dict[str, dict[str, RekeyPeer]] = {}
        for raw in output.splitlines():
            if row := re.fullmatch(r"(\S+)\s+(\S+)\s+(\d+)\s+(\S+)", raw.strip()):
                dst, src, conn_id, status = row.groups()
                peer = peers.setdefault(src, {}).setdefault(dst, {"connections": {}})
                if conn_id in peer["connections"]:
                    msg = f"Duplicate GDOI connection ID {conn_id} for {src} to {dst}"
                    raise ValueError(msg)
                peer["connections"][conn_id] = {"status": status}
        if not peers:
            raise ValueError("No GDOI rekey associations")
        return {"peers": peers}
