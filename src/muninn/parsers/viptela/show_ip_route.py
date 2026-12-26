"""Parse ``show ip route`` on Cisco SD-WAN controllers (Viptela OS)."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan_tables import cells, table_rows
from muninn.parsers.viptela._common import EMPTY, tables
from muninn.patterns import IPV4_PREFIX, IPV4_PREFIX_RE
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_ip_route import ShowIpRouteResultWithNulls

VpnId = Annotated[str, SchemaDoc("VPN ID.")]


class Route(TypedDict):
    """One route to a prefix."""

    protocol: str
    protocol_sub_type: NotRequired[str]
    interface: NotRequired[str]
    next_hop: NotRequired[str]
    next_hop_vpn: NotRequired[str]
    tloc_ip: NotRequired[str]
    color: NotRequired[str]
    encap: NotRequired[str]
    status: NotRequired[list[str]]


class ShowIpRouteResult(TypedDict):
    """Routes by VPN, then prefix, then paths in table order."""

    vpns: dict[VpnId, dict[Prefix, list[Route]]]


_OPTIONAL = (
    "protocol_sub_type",
    "interface",
    "next_hop",
    "next_hop_vpn",
    "tloc_ip",
    "color",
    "encap",
)


_HEADER = "VPN PREFIX PROTOCOL SUB TYPE IF NAME ADDR VPN TLOC IP COLOR ENCAP STATUS"


def _aligned_output(output: str) -> str:
    """Recover empty cells and the full-width loopback column before splitting."""
    lines = output.splitlines()
    header = ""
    for index, line in enumerate(lines):
        if " ".join(line.split()) == _HEADER:
            header = line.strip()
        elif header and re.match(r"\s*\d+\s+", line) and len(line.split()) < 11:
            # Long loopback names run into the dash in the next-hop column.
            row = re.sub(
                r"^(\d+\s+\S+\s+\S+\s+\S+\s+\S+)-(?=\s)", r"\1 -", line.strip()
            )
            try:
                values = cells(row, header)
            except ValueError:
                # Retain the released parser's tolerance of unrelated lines.
                continue
            if len(values) == 11 and all(values[:3]):
                lines[index] = " ".join(value or "-" for value in values)
    return "\n".join(lines)


def _rows(output: str, *, plural: bool) -> list[list[str]]:
    """Validate the echoed plural form while preserving partial legacy tables."""
    if plural:
        rows = []
        for line in table_rows(output, _HEADER):
            row = line.split()
            if (
                len(row) != 11
                or not row[0].isdecimal()
                or not IPV4_PREFIX_RE.fullmatch(row[1])
            ):
                raise ValueError(f"Invalid IP route: {line}")
            rows.append(row)
        return rows
    return [
        row
        for header, rows in tables(output)
        if "PREFIX" in header and "PROTOCOL" in header
        for row in rows
        if len(row) == 11
    ]


def _route(row: list[str]) -> Route:
    route = Route(protocol=row[2])
    if row[10] not in EMPTY:
        route["status"] = row[10].split(",")
    for name, value in zip(_OPTIONAL, row[3:10], strict=True):
        if value not in EMPTY:
            route[name] = value  # type: ignore[literal-required]
    if "interface" in route:
        route["interface"] = canonical_interface_name(
            route["interface"], os=OS.CISCO_VIPTELA
        )
    return route


@register(
    OS.CISCO_VIPTELA,
    rf"show ip routes vpn (?P<vpn>\d+) (?P<prefix>{IPV4_PREFIX})",
    doc_template="show ip routes vpn <vpn> <prefix>",
)
@register(
    OS.CISCO_VIPTELA,
    r"show ip routes vpn (?P<vpn>\d+)",
    doc_template="show ip routes vpn <vpn>",
)
@register(OS.CISCO_VIPTELA, "show ip routes")
@register(OS.CISCO_VIPTELA, r"show ip route vpn (?P<vpn>\d+)")
@register(OS.CISCO_VIPTELA, "show ip route")
class ShowIpRouteParser(BaseParser[ShowIpRouteResult, "ShowIpRouteResultWithNulls"]):
    """Read every route: protocol, interface, next hop, TLOC and status flags.

    Also registered for ``show ip route vpn <vpn>``, which prints the same
    table for one VPN.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteResult:
        """Read the 11-column table; ``-`` means the column does not apply."""
        vpns: dict[str, dict[str, list[Route]]] = {}
        plural = bool(
            re.search(r"(?im)^\s*(?:\S*[>#]\s*)?sh(?:ow)? ip routes\b", output)
        )
        for row in _rows(_aligned_output(output), plural=plural):
            route = _route(row)
            routes = vpns.setdefault(row[0], {}).setdefault(row[1], [])
            if plural and route in routes:
                raise ValueError(f"Duplicate IP route: {' '.join(row)}")
            routes.append(route)
        if not vpns:
            raise ValueError("No routes in the output")
        return ShowIpRouteResult(vpns=vpns)
