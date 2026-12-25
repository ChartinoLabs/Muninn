"""Parser for 'show bgp evpn summary' on Arista EOS."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.parsers.arista_eos import show_ipv6_bgp_summary as bgp
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_bgp_evpn_summary import (
        ShowBgpEvpnSummaryResultWithNulls,
    )


class NeighborEntry(TypedDict, total=False):
    """EVPN session state and reported counters."""

    version: int
    remote_as: str
    msg_rcvd: int
    msg_sent: int
    in_queue: int
    out_queue: int
    up_down: str
    state: str
    prefix_received: int
    prefix_accepted: int


class VrfEntry(TypedDict):
    """Router and EVPN peers in one VRF."""

    router_id: str
    local_as: str
    neighbors: NotRequired[dict[NeighborAddress, NeighborEntry]]


class ShowBgpEvpnSummaryResult(TypedDict):
    """EVPN summaries by printed VRF name."""

    vrfs: dict[VrfName, VrfEntry]


def _state(entry: NeighborEntry, text: str, line: str, accepted: int) -> None:
    # The two prefix columns can be blank independently of one another.
    fields = text.split()
    state = "" if fields[0].isdecimal() else fields.pop(0)
    if fields and fields[0].startswith("("):
        state += " " + fields.pop(0)
    if populated(state):
        entry["state"] = state
    if len(fields) > 2:
        raise ValueError(f"Invalid BGP neighbor: {line}")
    if len(fields) == 1 and line.rfind(fields[0]) >= accepted:
        fields.insert(0, "")
    if fields and populated(fields[0]):
        entry["prefix_received"] = int(fields[0])
    if len(fields) == 2 and populated(fields[1]):
        entry["prefix_accepted"] = int(fields[1])


def _cells(line: str, header: str) -> list[str]:
    # Numeric counters are right aligned. When an interior cell is blank,
    # use the printed right edges to keep the remaining values in place.
    cells = line.split(maxsplit=8)
    ends = [
        header.index(label) + len(label)
        for label in ("MsgRcvd", "MsgSent", "InQ", "OutQ", "Up/Down")
    ]
    start = header.index("MsgRcvd")
    if len(line) <= ends[-1] or not all(line[end].isspace() for end in ends):
        return cells
    leading = line[:start].split()
    if len(leading) != 3:
        return cells
    for end in ends:
        value = line[start:end].strip()
        if len(value.split()) > 1:
            return cells
        leading.append(value)
        start = end
    return [*leading, line[start:].strip()]


def _neighbor(line: str, header: str) -> tuple[str, NeighborEntry]:
    try:
        address, version, remote_as, recv, sent, inq, outq, uptime, state = _cells(
            line, header
        )
        ip_address(address)
        entry = NeighborEntry()
        if populated(version):
            entry["version"] = int(version)
        if populated(remote_as):
            entry["remote_as"] = remote_as
        if populated(recv):
            entry["msg_rcvd"] = int(recv)
        if populated(sent):
            entry["msg_sent"] = int(sent)
        if populated(inq):
            entry["in_queue"] = int(inq)
        if populated(outq):
            entry["out_queue"] = int(outq)
        if populated(uptime):
            entry["up_down"] = uptime
        if state:
            _state(entry, state, line, header.index("PfxAcc"))
    except ValueError as exc:
        raise ValueError(f"Invalid BGP neighbor: {line}") from exc
    return address, entry


def _section(lines: list[str]) -> VrfEntry:
    if not lines or not (router := bgp._ROUTER_ID_RE.fullmatch(lines[0].strip())):
        raise ValueError(f"Missing BGP router identifier: {lines[:1]}")
    entry = VrfEntry(router_id=router["router_id"], local_as=router["local_as"])
    lines = lines[1:]
    if lines and lines[0].strip() == "Neighbor Status Codes: m - Under maintenance":
        lines = lines[1:]
    if not lines:
        return entry
    if not bgp._NEIGHBOR_HEADER_SPLIT_RE.fullmatch(lines[0].strip()):
        raise ValueError(f"Invalid BGP header: {lines[0]}")
    entry["neighbors"] = {}
    for line in unwrap_names(lines[1:]):
        address, neighbor = _neighbor(line, lines[0])
        if address in entry["neighbors"]:
            raise ValueError(f"Duplicate BGP neighbor: {line}")
        entry["neighbors"][address] = neighbor
    return entry


@register(OS.ARISTA_EOS, "show bgp evpn summary")
class ShowBgpEvpnSummaryParser(
    BaseParser[ShowBgpEvpnSummaryResult, "ShowBgpEvpnSummaryResultWithNulls"]
):
    """Parse the split state and prefix columns in EOS EVPN summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpEvpnSummaryResult:
        """Group neighbors under the printed VRF."""
        sections: dict[str, list[str]] = {}
        rows = None
        for line in cli_lines(output, cls.command):
            if match := bgp._VRF_BANNER_RE.fullmatch(line.strip()):
                if match["vrf"] in sections:
                    raise ValueError(f"Duplicate BGP VRF: {line}")
                rows = sections[match["vrf"]] = []
            elif rows is None:
                raise ValueError(f"Missing BGP VRF before: {line}")
            else:
                rows.append(line)
        if not sections:
            raise ValueError("Missing BGP VRF")
        return {"vrfs": {name: _section(lines) for name, lines in sections.items()}}
