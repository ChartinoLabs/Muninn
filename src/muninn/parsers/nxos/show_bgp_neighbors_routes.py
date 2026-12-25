"""NX-OS routes and advertised routes for BGP neighbors."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import NEIGHBOR
from muninn.parsers.nxos._cli import insert
from muninn.parsers.nxos.show_ip_bgp import AddressFamilyEntry, parse_peer_table
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_neighbors_routes import (
        ShowBgpNeighborsRoutesResultWithNulls,
    )


class PeerEntry(TypedDict):
    """Per-family tables and headings printed without a table."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


class PeerTables(TypedDict, total=False):
    """Neighbor tables and unsuccessful lookups in the same scope."""

    neighbors: dict[NeighborAddress, PeerEntry]
    missing_neighbors: list[str]


class ShowBgpNeighborsRoutesResult(PeerTables):
    """Peers without a printed VRF stay at the top level."""

    vrfs: NotRequired[dict[VrfName, PeerTables]]


_ECHO = re.compile(rf"(?:\S*#\s*)?{NEIGHBOR} (?:advertised-)?routes", re.I)
_PEER = re.compile(r"Peer (\S+) routes for address family (.+):")
_MISSING = re.compile(r"Can't find neighbor (\S+)(?: in VRF (\S+))?")


def _scope(result: ShowBgpNeighborsRoutesResult, vrf: str | None) -> PeerTables:
    if not vrf or vrf.lower() == "all":
        return result
    return result.setdefault("vrfs", {}).setdefault(vrf, {})


def _save(scope: PeerTables, header: re.Match[str], rows: list[str]) -> None:
    peer = scope.setdefault("neighbors", {}).setdefault(
        header[1], {"address_families": {}}
    )
    insert(peer["address_families"], header[2], parse_peer_table(rows), header[0])


@register(
    OS.CISCO_NXOS,
    rf"{NEIGHBOR} advertised-routes",
    doc_template="show bgp vrf <vrf> <address-family> neighbors "
    "<neighbor> advertised-routes",
)
@register(
    OS.CISCO_NXOS,
    rf"{NEIGHBOR} routes",
    doc_template="show bgp vrf <vrf> <address-family> neighbors <neighbor> routes",
)
class ShowBgpNeighborsRoutesParser(
    BaseParser[ShowBgpNeighborsRoutesResult, "ShowBgpNeighborsRoutesResultWithNulls"]
):
    """Parse the same peer table in both directions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpNeighborsRoutesResult:
        """An unsuccessful lookup in one VRF may accompany valid routes in another."""
        result = ShowBgpNeighborsRoutesResult()
        vrf = None
        header = None
        rows: list[str] = []
        for raw in output.expandtabs().splitlines():
            line = raw.rstrip()
            if not line or re.fullmatch(r"\S*#", line):
                continue
            if echo := _ECHO.fullmatch(line.strip()):
                if header:
                    _save(_scope(result, vrf), header, rows)
                vrf, header, rows = echo["vrf"], None, []
            elif match := _PEER.fullmatch(line):
                if header:
                    _save(_scope(result, vrf), header, rows)
                header, rows = match, []
            elif missing := _MISSING.fullmatch(line):
                scope = _scope(result, missing[2] or vrf)
                scope.setdefault("missing_neighbors", []).append(missing[1])
            elif header:
                rows.append(line)
            else:
                raise ValueError(f"Unexpected peer route line: {line}")
        if header:
            _save(_scope(result, vrf), header, rows)
        return result
