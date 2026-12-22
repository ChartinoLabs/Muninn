"""IOS-XE GDOI rekey association status."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_rekey_sa import RekeyResultWithNulls

SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]


class RekeyPeer(TypedDict):
    """Distinct states, including overlapping associations during rekey."""

    statuses: list[str]


class RekeyResult(TypedDict):
    """Source address to destination address to observed states."""

    peers: dict[SourceAddress, dict[DestinationAddress, RekeyPeer]]


@register(OS.CISCO_IOSXE, "show crypto gdoi rekey sa")
class ShowCryptoGdoiRekeySaParser(BaseParser[RekeyResult, "RekeyResultWithNulls"]):
    """Discard transient connection IDs and group by endpoint pair."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> RekeyResult:
        """Accumulate each peer's statuses without overwriting concurrent SAs."""
        peers: dict[str, dict[str, RekeyPeer]] = {}
        for raw in output.splitlines():
            if row := re.fullmatch(r"(\S+)\s+(\S+)\s+\d+\s+(\S+)", raw.strip()):
                dst, src, status = row.groups()
                peer = peers.setdefault(src, {}).setdefault(dst, {"statuses": []})
                if status not in peer["statuses"]:
                    peer["statuses"].append(status)
        if not peers:
            raise ValueError("No GDOI rekey associations")
        return {"peers": peers}
