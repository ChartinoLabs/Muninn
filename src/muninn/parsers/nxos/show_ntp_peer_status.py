"""Parse NX-OS 'show ntp peer-status' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import aligned_cells, counts, insert, lines, placeholder
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ntp_peer_status import ShowNtpPeerStatusResultWithNulls

RemoteAddress = Annotated[str, SchemaDoc("Remote NTP address.")]


class PeerStatus(TypedDict):
    """Selection flag and polling statistics for one remote address."""

    flag: NotRequired[str]
    local: NotRequired[str]
    stratum: NotRequired[int]
    poll: NotRequired[int]
    reach: NotRequired[int]
    delay: NotRequired[float]


class NtpVrf(TypedDict):
    """Peers with an explicit VRF."""

    peers: dict[RemoteAddress, PeerStatus]


class ShowNtpPeerStatusResult(TypedDict):
    """NTP status with unscoped peers kept outside the VRF table."""

    total_peers: NotRequired[int]
    vrfs: NotRequired[dict[VrfName, NtpVrf]]
    peers: NotRequired[dict[RemoteAddress, PeerStatus]]


_HEADINGS = {
    "* - selected for sync, + - peer mode(active),",
    "- - peer mode(passive), = - polled in client mode",
    "remote local",
    "st poll reach delay vrf",
}
_REMOTE = re.compile(rf"([^\d\s]?)({IPV4_ADDRESS})")
# When the terminal wraps, the five-decimal delay can touch the VRF.
_JOINED = re.compile(r"(?<!\S)(\d+\.\d{5}|--)(?=\S+$)")


def _status(remote: re.Match[str], cells: list[str], line: str) -> PeerStatus:
    local, st, poll, reach, delay = cells
    entry = cast(
        PeerStatus, counts(("stratum", "poll", "reach"), [st, poll, reach], line)
    )
    if remote[1]:
        entry["flag"] = remote[1]
    if not placeholder(local):
        if not re.fullmatch(IPV4_ADDRESS, local):
            raise ValueError(f"Invalid local address: {line}")
        entry["local"] = local
    if not placeholder(delay):
        if not re.fullmatch(r"\d+(?:\.\d+)?", delay):
            raise ValueError(f"Invalid NTP delay: {line}")
        entry["delay"] = float(delay)
    return entry


def _peer(line: str, header: str, rows: Iterator[str]) -> tuple[str, str, PeerStatus]:
    fields = line.split()
    remote = _REMOTE.fullmatch(fields[0])
    if not remote or len(fields) == 1:
        raise ValueError(f"Invalid NTP status row: {line}")
    if len(fields) == 2:
        # A wrapped row starts the polling columns on the next line.
        tail = next(rows, "")
        if not tail or _REMOTE.fullmatch(tail.split()[0]):
            raise ValueError(f"Missing NTP polling data: {line}")
        cells = [
            fields[1],
            *aligned_cells(_JOINED.sub(r"\1 ", tail), (1, 5, 12, 18, 26)),
        ]
        line += " " + tail
    else:
        if not header:
            raise ValueError(f"Missing NTP columns: {line}")
        local = header.index("local")
        start = header.index("st")
        # The local and polling columns shift together on longer address rows.
        end = line.index(fields[0]) + len(fields[0])
        second = line.index(fields[1], end)
        if second < start:
            start += second - local
        elif second <= start + 4:
            # With no local address the stratum is the first polling cell.
            start = second + len(fields[1]) - 3
        positions = (local, start + 2, start + 6, start + 14, start + 19, start + 27)
        cells = aligned_cells(_JOINED.sub(r"\1 ", line), positions, skip=end)
    vrf = cells.pop()
    return remote[2], vrf, _status(remote, cells, line)


@register(OS.CISCO_NXOS, "show ntp peer-status")
class ShowNtpPeerStatusParser(
    BaseParser[ShowNtpPeerStatusResult, "ShowNtpPeerStatusResultWithNulls"]
):
    """Parse 'show ntp peer-status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpPeerStatusResult:
        """Read the CLI output."""
        rows = lines(output, "show ntp peer-status", keep_indent=True)
        first = next(rows, "")
        total = re.fullmatch(r"Total peers\s*:\s*(\S+)", first.strip())
        if not total:
            raise ValueError(f"Expected NTP peer total: {first}")
        result = cast(
            ShowNtpPeerStatusResult, counts(("total_peers",), [total[1]], first)
        )
        header = ""
        for line in rows:
            heading = " ".join(line.split())
            if heading == "remote local st poll reach delay vrf":
                header = line
                continue
            if heading in _HEADINGS:
                continue
            address, vrf, status = _peer(line, header, rows)
            if not placeholder(vrf):
                group = result.setdefault("vrfs", {}).setdefault(vrf, {"peers": {}})
                peers = group["peers"]
            else:
                peers = result.setdefault("peers", {})
            insert(peers, address, status, line)
        if "vrfs" not in result and "peers" not in result:
            raise ValueError("No NTP status rows found")
        return result
