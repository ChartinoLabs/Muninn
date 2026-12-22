"""Parse IOS-XR `show msdp statistics peer`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

from ._multicast import ADDRESS, blocks

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_msdp_statistics_peer import ResultWithNulls


class Totals(TypedDict):
    """Directional TLV counts."""

    total: int
    keepalives: NotRequired[int]
    notifications: NotRequired[int]
    sas: NotRequired[int]
    sa_requests: NotRequired[int]
    sa_responses: NotRequired[int]
    unknowns: NotRequired[int]


class Peer(TypedDict):
    """Session and message totals."""

    as_number: str
    state: str
    active_sas: int
    tlv_received: NotRequired[Totals]
    tlv_sent: NotRequired[Totals]
    sa_messages_received: NotRequired[int]
    sa_messages_sent: NotRequired[int]


class Result(TypedDict):
    """Peer statistics by VRF."""

    vrfs: dict[VrfName, dict[NeighborAddress, Peer]]


_PEER = rf"Peer ({ADDRESS})\s*:\s+AS is ([^,]+), State is ([^,]+), (\d+) active SAs"


def _counts(totals: Totals, line: str) -> None:
    if match := re.fullmatch(r"(\d+) keepalives, (\d+) notifications", line):
        if "keepalives" in totals:
            raise ValueError(line)
        totals["keepalives"], totals["notifications"] = int(match[1]), int(match[2])
    elif match := re.fullmatch(r"(\d+) SAs, (\d+) SA Requests", line):
        if "sas" in totals:
            raise ValueError(line)
        totals["sas"], totals["sa_requests"] = int(match[1]), int(match[2])
    elif match := re.fullmatch(r"(\d+) SA responses(?:, (\d+) unknowns)?", line):
        if "sa_responses" in totals:
            raise ValueError(line)
        totals["sa_responses"] = int(match[1])
        if match[2]:
            totals["unknowns"] = int(match[2])
    else:
        raise ValueError(line)


def _direction(peer: Peer, line: str) -> Totals:
    match = re.fullmatch(r"TLV (Rcvd|Sent)\s*:\s*(\d+) total", line)
    if not match:
        raise ValueError(line)
    totals = Totals(total=int(match[2]))
    if match[1] == "Rcvd":
        if "tlv_received" in peer:
            raise ValueError(line)
        peer["tlv_received"] = totals
    else:
        if "tlv_sent" in peer:
            raise ValueError(line)
        peer["tlv_sent"] = totals
    return totals


def _stats(peer: Peer, lines: list[str]) -> None:
    totals = None
    skip_direction = False
    for line in lines:
        if line.startswith(("TLV Rcvd", "TLV Sent")):
            skip_direction = False
            totals = _direction(peer, line)
        elif re.match(r"TLV \S+\s*:", line):
            skip_direction = True
        elif line.startswith("SA msgs"):
            messages = re.fullmatch(r"SA msgs\s*:\s*(\d+) received, (\d+) sent", line)
            totals = None
            if not messages or "sa_messages_received" in peer:
                raise ValueError(line)
            peer["sa_messages_received"] = int(messages[1])
            peer["sa_messages_sent"] = int(messages[2])
        elif not skip_direction and re.match(
            r"\d+ (?:keepalives|SAs|SA responses)\b", line
        ):
            if totals is None:
                raise ValueError(line)
            _counts(totals, line)


@register(
    OS.CISCO_IOSXR,
    r"show msdp(?: vrf (?P<vrf_name>\S+))? statistics peer"
    rf"(?: (?P<peer>{ADDRESS}))?",
    doc_template="show msdp [vrf <vrf-name>] statistics peer [<peer>]",
)
class ShowMsdpStatisticsPeerParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show msdp statistics peer."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract msdp statistics peer data."""
        vrfs: dict[str, dict[str, Peer]] = {}
        for header, lines in blocks(
            output, r"MSDP Peer Statistics :- (.+)", "MSDP Peer Statistics"
        ):
            peers = vrfs.setdefault(header[1], {})
            for match, details in blocks(
                lines,
                _PEER,
                rf"Peer (?:{ADDRESS}(?:\s|:|$)|\S+ : AS )",
                allow_empty=True,
            ):
                if match[1] in peers:
                    raise ValueError("Repeated peer statistics")
                peer: Peer = {
                    "as_number": match[2],
                    "state": match[3],
                    "active_sas": int(match[4]),
                }
                _stats(peer, details)
                peers[match[1]] = peer
        return {"vrfs": vrfs}
