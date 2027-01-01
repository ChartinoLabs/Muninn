"""Parser for 'show crypto isakmp sa' command on Cisco IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_isakmp_sa import (
        ShowCryptoIsakmpSaResultWithNulls,
    )

FirstEndpoint = Annotated[
    str, SchemaDoc("First peer IP address in lexicographic order.")
]
SecondEndpoint = Annotated[
    str, SchemaDoc("Second peer IP address in lexicographic order.")
]
ConnectionId = Annotated[str, SchemaDoc("ISAKMP connection ID.")]

# Section headers
_IPV4_HEADER_RE = re.compile(r"^\s*IPv4\s+Crypto\s+ISAKMP\s+SA\s*$")
_IPV6_HEADER_RE = re.compile(r"^\s*IPv6\s+Crypto\s+ISAKMP\s+SA\s*$")

# The IPv6 captures include dotted groups as well as the double colon.
_IPV6_ADDRESS = r"(?:[\da-fA-F.:]*::[\da-fA-F.:]*|(?:[\da-fA-F]+:){6,7}[\da-fA-F.]+)"
_ROW_START = re.compile(rf"^\s*(?:{IPV4_ADDRESS}|{_IPV6_ADDRESS})(?:\s|$)")

# The profile name after status has no column heading. Keep the deletion
# marker separate so it can never become a profile or a peer status.
_ENTRY_RE = re.compile(
    r"^\s*(?P<dst>\S+)\s+(?P<src>\S+)\s+(?P<state>\S+)"
    r"\s+(?P<conn_id>\d+)\s+(?P<status>(?!\(deleted\)(?:\s|$))\S+)"
    rf"(?:\s+(?:(?P<deleted>\(deleted\))|(?P<profile>{CELL})))?\s*$"
)


class IsakmpSaEntry(TypedDict):
    """Schema for a single ISAKMP Security Association entry."""

    dst: str
    src: str
    state: str
    conn_id: int
    status: str
    deleted: NotRequired[bool]
    isakmp_profile_name: NotRequired[str]


class EstablishedPeer(TypedDict):
    """Distinct statuses across concurrent established SAs for two endpoints."""

    statuses: list[str]


class ShowCryptoIsakmpSaResult(TypedDict):
    """Schema for 'show crypto isakmp sa' parsed output.

    The output is split into two address-family sections. Each section
    maps the ISAKMP connection identifier (``conn-id``) to its entry.
    Connection identifiers are unique within a section, so using them
    as the dictionary key avoids collisions when multiple SAs share a
    destination address.
    """

    established_peers: NotRequired[
        dict[FirstEndpoint, dict[SecondEndpoint, EstablishedPeer]]
    ]
    ipv4_sa: NotRequired[dict[ConnectionId, IsakmpSaEntry]]
    ipv6_sa: NotRequired[dict[ConnectionId, IsakmpSaEntry]]


def _parse_section(lines: list[str], address: str) -> dict[str, IsakmpSaEntry]:
    """Parse a single address-family section into a dict of entries."""
    entries: dict[str, IsakmpSaEntry] = {}
    for line in lines:
        m = _ENTRY_RE.match(line)
        if not m or not all(re.fullmatch(address, m[key]) for key in ("dst", "src")):
            raise ValueError(f"Invalid ISAKMP association: {line}")
        conn_id = int(m.group("conn_id"))
        entry = IsakmpSaEntry(
            dst=m.group("dst"),
            src=m.group("src"),
            state=m.group("state"),
            conn_id=conn_id,
            status=m.group("status"),
        )
        if m["deleted"]:
            entry["deleted"] = True
        if m["profile"] and not is_placeholder(m["profile"]):
            entry["isakmp_profile_name"] = m["profile"]
        add(entries, str(conn_id), entry, line)
    return entries


def _split_sections(output: str) -> tuple[list[str], list[str], bool, bool]:
    """Split raw output into IPv4 and IPv6 sections.

    Returns:
        Tuple of (ipv4 section lines, ipv6 section lines, ipv4 header
        seen, ipv6 header seen). The header-seen flags distinguish
        "section header absent" from "section header present but
        contains no entries" — both produce an empty list of lines.
    """
    ipv4_lines: list[str] = []
    ipv6_lines: list[str] = []
    ipv4_seen = False
    ipv6_seen = False
    current: list[str] | None = None

    for line in output.splitlines():
        if _IPV4_HEADER_RE.match(line):
            current = ipv4_lines
            ipv4_seen = True
            continue
        if _IPV6_HEADER_RE.match(line):
            current = ipv6_lines
            ipv6_seen = True
            continue
        if _ROW_START.match(line):
            if current is None:
                raise ValueError(f"Missing ISAKMP section before: {line}")
            current.append(line)

    return ipv4_lines, ipv6_lines, ipv4_seen, ipv6_seen


@register(OS.CISCO_IOSXE, "show crypto isakmp sa")
class ShowCryptoIsakmpSaParser(
    BaseParser[ShowCryptoIsakmpSaResult, "ShowCryptoIsakmpSaResultWithNulls"]
):
    """Parser for 'show crypto isakmp sa' on Cisco IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIsakmpSaResult:
        """Parse 'show crypto isakmp sa' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed structure with separate ``ipv4_sa`` and ``ipv6_sa``
            dictionaries keyed by ISAKMP connection identifier. Empty dictionaries
            represent printed sections with no active SAs.

        Raises:
            ValueError: If neither the IPv4 nor IPv6 section header is
                present in the output (indicates the output is not
                from this command).
        """
        ipv4_lines, ipv6_lines, ipv4_seen, ipv6_seen = _split_sections(output)
        if not ipv4_seen and not ipv6_seen:
            msg = "No IPv4 or IPv6 Crypto ISAKMP SA section header found in output"
            raise ValueError(msg)

        result: ShowCryptoIsakmpSaResult = {}
        ipv4 = _parse_section(ipv4_lines, IPV4_ADDRESS)
        ipv6 = _parse_section(ipv6_lines, _IPV6_ADDRESS)
        if ipv4_seen:
            result["ipv4_sa"] = ipv4
        if ipv6_seen:
            result["ipv6_sa"] = ipv6

        # Initiator and responder can switch after a rekey. Group live
        # associations by unordered endpoint pair, without connection IDs.
        peers: dict[str, dict[str, EstablishedPeer]] = {}
        for row in (*ipv4.values(), *ipv6.values()):
            if row["state"] != "QM_IDLE" or row.get("deleted"):
                continue
            a, b = sorted((row["src"], row["dst"]))
            peer = peers.setdefault(a, {}).setdefault(b, {"statuses": []})
            if row["status"] not in peer["statuses"]:
                peer["statuses"].append(row["status"])
        if peers:
            result["established_peers"] = peers
        return result
