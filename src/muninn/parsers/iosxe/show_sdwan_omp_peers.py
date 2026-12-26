"""Parser for 'show sdwan omp peers' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._fhs import MISSING, NUMBER, present
from ._fields import add, cli_lines
from ._sdwan_tables import table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_peers import ShowSdwanOmpPeersResultWithNulls


class RouteStats(TypedDict):
    """Schema for route statistics (received/installed/sent)."""

    received: int
    installed: int
    sent: int


class OmpPeerEntry(TypedDict):
    """Schema for a single OMP peer entry."""

    type: str
    domain_id: NotRequired[int]
    overlay_id: NotRequired[int]
    site_id: NotRequired[int]
    state: str
    uptime: NotRequired[str]
    routes: NotRequired[RouteStats]
    tenant_id: NotRequired[int]
    region_id: NotRequired[str]


class ShowSdwanOmpPeersResult(TypedDict):
    """Schema for 'show sdwan omp peers' parsed output."""

    peers: dict[NeighborAddress, OmpPeerEntry]


@register(
    OS.CISCO_IOSXE,
    r"show sdwan tenant (?P<tenant>[^\s|]+) omp peers",
    doc_template="show sdwan tenant <tenant> omp peers",
)
@register(OS.CISCO_VIPTELA, "show omp peers")
@register(OS.CISCO_IOSXE, "show sdwan omp peers")
class ShowSdwanOmpPeersParser(
    BaseParser[ShowSdwanOmpPeersResult, "ShowSdwanOmpPeersResultWithNulls"]
):
    """Parser for 'show sdwan omp peers' command.

    Example output:
        PEER          TYPE    DOMAIN OVERLAY SITE
                                ID     ID     ID   STATE UPTIME     R/I/S
        10.4.1.4      vsmart  1      1       55   up    0:01:24:29 4/0/4
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    # Standard format (no tenant column):
    # 10.4.1.4    vsmart 1 1 4294945506up 6:13:57:28 4/0/4
    # 10.115.55.5 vedge  1 1 55 up        0:01:24:29 1/0/1
    _PEER_PATTERN = re.compile(
        rf"^(?P<peer>{IPV4_ADDRESS})\s+"
        r"(?P<type>\S+)\s+"
        rf"(?P<domain_id>{NUMBER})\s+"
        rf"(?P<overlay_id>{NUMBER})\s+"
        rf"(?P<site_id>{NUMBER})(?:\s+|(?=[^\d\s]))"
        r"(?P<state>\S+)"
        rf"(?:\s+(?P<uptime>[^/\s]+|{MISSING}))?"
        rf"(?:\s+(?P<ris>\d+/\d+/\d+|{MISSING}))?$"
    )

    # Tenant format (with tenant ID and optional region ID columns):
    # 0  10.8.1.82  vsmart  1  1  1001  None  up  90:21:24:08  61/37/24
    _TENANT_PEER_PATTERN = re.compile(
        r"^(?P<tenant_id>\d+)\s+"
        rf"(?P<peer>{IPV4_ADDRESS})\s+"
        r"(?P<type>\S+)\s+"
        rf"(?P<domain_id>{NUMBER})\s+"
        rf"(?P<overlay_id>{NUMBER})\s+"
        rf"(?P<site_id>{NUMBER})\s+"
        r"(?:(?P<region_id>\S+)\s+(?!\d+[:/]|--?(?:\s|$)))?"
        r"(?P<state>\S+)"
        rf"(?:\s+(?P<uptime>[^/\s]+|{MISSING}))?"
        rf"(?:\s+(?P<ris>\d+/\d+/\d+|{MISSING}))?$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpPeersResult:
        """Parse 'show sdwan omp peers' output.

        Args:
            output: Raw CLI output from 'show sdwan omp peers' command.

        Returns:
            Parsed OMP peer data keyed by peer IP address.

        Raises:
            ValueError: If no peers found in output.
        """
        peers: dict[str, OmpPeerEntry] = {}

        # The released command also accepts partial tables without headings.
        tenant_view = re.search(r"(?im)show sdwan tenant \S+ omp peers\s*$", output)
        lines = (
            table_rows(output, "ID PEER TYPE ID ID ID ID STATE UPTIME R/I/S")
            if tenant_view
            else cli_lines(output)
        )
        header = re.search(r"(?m)^ID +PEER +TYPE +ID +ID +ID +ID +STATE", output)
        region = (
            slice(header[0].rindex("ID"), header[0].index("STATE")) if header else None
        )
        for line in lines:
            # Keep a blank region from consuming an idle peer's state.
            if region and line[region].isspace():
                line = line[: region.start] + "- " + line[region.stop :]
            entry = cls._try_tenant_format(line) or cls._try_standard_format(line)
            if entry is None:
                if tenant_view:
                    raise ValueError(f"Invalid OMP peer row: {line}")
                continue
            peer_ip, peer_entry = entry
            add(peers, peer_ip, peer_entry, line)

        if not peers:
            raise ValueError("No OMP peers found in output")
        return ShowSdwanOmpPeersResult(peers=peers)

    @classmethod
    def _try_standard_format(cls, line: str) -> tuple[str, OmpPeerEntry] | None:
        """Try to parse a line using the standard (no-tenant) format."""
        match = cls._PEER_PATTERN.match(line)
        if not match:
            return None
        return cls._build_entry(match)

    @classmethod
    def _try_tenant_format(cls, line: str) -> tuple[str, OmpPeerEntry] | None:
        """Try to parse a line using the tenant format."""
        match = cls._TENANT_PEER_PATTERN.match(line)
        if not match:
            return None
        peer_ip, entry = cls._build_entry(match)
        entry["tenant_id"] = int(match.group("tenant_id"))
        region_id = match.group("region_id")
        if present(region_id):
            entry["region_id"] = region_id
        return peer_ip, entry

    @classmethod
    def _build_entry(cls, match: re.Match[str]) -> tuple[str, OmpPeerEntry]:
        """Build an OmpPeerEntry from a regex match."""
        entry = OmpPeerEntry(
            type=match.group("type"),
            state=match.group("state"),
        )
        if match["domain_id"].isdecimal():
            entry["domain_id"] = int(match["domain_id"])
        if match["overlay_id"].isdecimal():
            entry["overlay_id"] = int(match["overlay_id"])
        if match["site_id"].isdecimal():
            entry["site_id"] = int(match["site_id"])
        if present(match["uptime"]):
            entry["uptime"] = match["uptime"]
        if present(match["ris"]):
            recv, install, sent = match["ris"].split("/")
            entry["routes"] = RouteStats(
                received=int(recv), installed=int(install), sent=int(sent)
            )
        return match.group("peer"), entry
