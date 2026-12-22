"""Parse ``show ntp peer`` on Cisco SD-WAN controllers (Viptela OS)."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_ntp_peer import ShowNtpPeerResultWithNulls

PeerIndex = Annotated[str, SchemaDoc("NTP peer index.")]


class NtpPeer(TypedDict):
    """One NTP association, as ntpq prints it."""

    remote: str
    refid: NotRequired[str]
    stratum: NotRequired[int]
    type: NotRequired[str]
    when: NotRequired[str]
    poll: NotRequired[int]
    reach: NotRequired[int]
    delay: NotRequired[float]
    offset: NotRequired[float]
    jitter: NotRequired[float]


class ShowNtpPeerResult(TypedDict):
    """NTP associations keyed by their index."""

    peers: dict[PeerIndex, NtpPeer]


_CONVERT: dict[str, tuple[str, type]] = {
    "refid": ("refid", str),
    "st": ("stratum", int),
    "type": ("type", str),
    "when": ("when", str),
    "poll": ("poll", int),
    "reach": ("reach", int),
    "delay": ("delay", float),
    "offset": ("offset", float),
    "jitter": ("jitter", float),
}


def _peer(fields: dict[str, str]) -> NtpPeer:
    """Build one peer; ``-`` means the field has no value yet."""
    peer: dict[str, object] = {"remote": fields["remote"]}
    for key, (name, kind) in _CONVERT.items():
        if fields.get(key, "-") != "-":
            peer[name] = kind(fields[key])
    return cast("NtpPeer", peer)


@register(OS.CISCO_VIPTELA, "show ntp peer")
class ShowNtpPeerParser(BaseParser[ShowNtpPeerResult, "ShowNtpPeerResultWithNulls"]):
    """Read each peer's address, reference, stratum, reach and timing.

    ``reach`` is the octal reachability register, kept as its integer value
    (377 means the last eight polls answered).
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpPeerResult:
        """Read the ``ntp peer <n>`` blocks of key-value lines."""
        blocks: dict[str, dict[str, str]] = {}
        index = None
        fields: dict[str, str] = {}

        for line in output.splitlines():
            if match := re.match(r"^ntp peer (\S+)\s*$", line):
                index, fields = match[1], {}
                blocks[index] = fields
            elif index is not None and (
                match := re.match(r"^\s+(\w+)\s+(\S+)\s*$", line)
            ):
                fields[match[1]] = match[2]
        peers = {i: _peer(f) for i, f in blocks.items() if "remote" in f}
        if not peers:
            raise ValueError("No NTP peers in the output")
        return ShowNtpPeerResult(peers=peers)
