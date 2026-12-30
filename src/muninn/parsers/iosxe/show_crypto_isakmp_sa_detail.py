"""Parse IOS-XE 'show crypto isakmp sa detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import UNSET, command_body
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_crypto_isakmp_sa import FirstEndpoint, SecondEndpoint
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_isakmp_sa_detail import (
        ShowCryptoIsakmpSaDetailResultWithNulls,
    )


ConnectionId = Annotated[str, SchemaDoc("ISAKMP C-id.")]


class Association(TypedDict):
    """One ISAKMP security association."""

    local: str
    remote: str
    status: NotRequired[str]
    encryption: NotRequired[str]
    hash: NotRequired[str]
    auth: NotRequired[str]
    dh_group: NotRequired[int]
    lifetime: NotRequired[str]
    capabilities: NotRequired[str]
    engine_id: NotRequired[str]
    conn_id: NotRequired[int]
    deleted: NotRequired[bool]


class Family(TypedDict):
    """Connections with a blank I-VRF column and connections in named VRFs."""

    connections: NotRequired[dict[ConnectionId, Association]]
    vrfs: NotRequired[dict[VrfName, dict[ConnectionId, Association]]]


class EstablishedAssociation(TypedDict):
    """Negotiated settings that stay the same after a rekey."""

    status: NotRequired[str]
    encryption: str
    hash: NotRequired[str]
    auth: str
    dh_group: int
    capabilities: NotRequired[str]


class EstablishedPeer(TypedDict):
    """Distinct settings across concurrent SAs for two endpoints."""

    associations: list[EstablishedAssociation]


class EstablishedPeers(TypedDict):
    """Peers with a blank I-VRF column and peers in named VRFs."""

    peers: NotRequired[dict[FirstEndpoint, dict[SecondEndpoint, EstablishedPeer]]]
    vrfs: NotRequired[
        dict[VrfName, dict[FirstEndpoint, dict[SecondEndpoint, EstablishedPeer]]]
    ]


class ShowCryptoIsakmpSaDetailResult(TypedDict):
    """ISAKMP details by address family, inside VRF, and C-id."""

    established_peers: NotRequired[EstablishedPeers]
    ipv4_sa: NotRequired[Family]
    ipv6_sa: NotRequired[Family]


_COLUMNS = (
    r"C-id\s+Local\s+Remote\s+I-VRF\s+Status"
    r"\s+Encr\s+Hash\s+Auth\s+DH\s+Lifetime\s+Cap\."
)
_UNSET = UNSET | {"???", "????"}
_LEGEND = (
    r"Codes: C - IKE configuration mode, D - Dead Peer Detection",
    r"K - Keepalives, N - NAT-traversal",
    r"T - cTCP encapsulation, X - IKE Extended Authentication",
    r"psk - Preshared key, rsig - RSA signature",
    r"renc - RSA encryption",
)
# Newer releases pad the I-VRF column to this width in rows, not in the heading.
_WIDE_VRF = 33
_ADDRESS = rf"(?:{IPV4_ADDRESS}|[a-fA-F\d.]*:[a-fA-F\d.:]+)"
_PREFIX = rf"(?P<id>\d+)\s+(?P<local>{_ADDRESS})\s+(?P<remote>{_ADDRESS})"
_ROW = _PREFIX + r"\s+.+"
_FIELDS = (
    "status",
    "encryption",
    "hash",
    "auth",
    "dh_group",
    "lifetime",
    "capabilities",
)
# Column widths from the IPv4 heading, also used by headerless IPv6 rows.
_WIDTHS = (7, 5, 7, 5, 3, 9)
_WORD = re.compile(r"not set|\S+", re.I)


def _read_row(lines: Lines) -> re.Match[str]:
    line = lines.rows.popleft()
    # A long endpoint or VRF can put the remaining columns on the next line.
    if (
        re.fullmatch(rf"\d+\s+{_ADDRESS}(?:\s+{_ADDRESS}(?:\s+\S+)?)?", line)
        and re.fullmatch(r"\S+(?:\s+\S+){4,8}", lines.next_line)
        and not re.match(r"\d+\s+", lines.next_line)
    ):
        line += " " + lines.rows.popleft()
    row = re.fullmatch(_ROW, line)
    if not row:
        raise ValueError(f"Malformed ISAKMP row: {line}")
    return row


def _columns(row: re.Match[str]) -> tuple[str, dict[str, str]]:
    words = list(_WORD.finditer(row[0], row.end("remote")))
    # Remote and I-VRF occupy 16 and 7 columns. Count from Remote so an
    # expanded local address or C-id can move the rest of the row.
    vrf_start = max(row.start("remote") + 16, row.end("remote") + 1)
    status_start = vrf_start + 7
    vrf = ""
    first = words[0].start()
    in_vrf_column = vrf_start <= first < status_start and (
        first <= vrf_start + 1 or first - row.end("remote") <= 7
    )
    if len(words) == 8 or in_vrf_column:
        vrf = words.pop(0)[0]
        status_start += len(vrf)
    if words and words[0].start() >= vrf_start + _WIDE_VRF:
        status_start = vrf_start + _WIDE_VRF
    if not words or len(words) > len(_FIELDS):
        raise ValueError(f"Malformed ISAKMP columns: {row[0]}")
    if len(words) == len(_FIELDS):
        return vrf, dict(zip(_FIELDS, (word[0] for word in words), strict=True))

    # A blank column adds its full width to the preceding padding. Restart
    # at each printed value because a long status can shift later columns.
    fields = {}
    index = 0
    start = status_start
    for word in words:
        while index < len(_WIDTHS) and word.start() >= start + _WIDTHS[index]:
            start += _WIDTHS[index]
            index += 1
        if index >= len(_FIELDS):
            raise ValueError(f"Malformed ISAKMP columns: {row[0]}")
        fields[_FIELDS[index]] = word[0]
        if index < len(_WIDTHS):
            start = max(word.start() + _WIDTHS[index], word.end() + 1)
        index += 1
    return vrf, fields


def _engine(entry: Association, engine: re.Match[str]) -> None:
    if engine[1].casefold() in _UNSET:
        return
    pair = re.fullmatch(r"([^:]+):([^:]+)", engine[1])
    if not pair:
        raise ValueError(f"Malformed ISAKMP engine: {engine[0]}")
    if pair[1].casefold() not in _UNSET:
        entry["engine_id"] = pair[1]
    if pair[2].casefold() not in _UNSET:
        if not pair[2].isdecimal():
            raise ValueError(f"Malformed ISAKMP engine: {engine[0]}")
        entry["conn_id"] = int(pair[2])


def _association(
    row: re.Match[str], values: dict[str, str], lines: Lines
) -> Association:
    fields = {
        key: value for key, value in values.items() if value.casefold() not in _UNSET
    }
    entry = cast(Association, fields)
    entry["local"] = row["local"]
    entry["remote"] = row["remote"]
    if "dh_group" in entry:
        if not values["dh_group"].isdecimal():
            raise ValueError(f"Invalid ISAKMP DH group: {row[0]}")
        entry["dh_group"] = int(values["dh_group"])
    if engine := lines.take(r"Engine-id:Conn-id\s*=\s*(.+)"):
        _engine(entry, engine)
    if lines.take(r"\(deleted\)"):
        entry["deleted"] = True
    return entry


def _family(lines: Lines) -> Family:
    family = Family()
    lines.take(_COLUMNS)
    while lines.rows and not lines.next_line.startswith("IPv"):
        row = _read_row(lines)
        vrf, values = _columns(row)
        if vrf and vrf.lower() not in _UNSET:
            entries = family.setdefault("vrfs", {}).setdefault(vrf, {})
        else:
            entries = family.setdefault("connections", {})
        if row["id"] in entries:
            raise ValueError(f"Duplicate ISAKMP C-id: {row[0]}")
        entries[row["id"]] = _association(row, values, lines)
    return family


_STABLE_FIELDS = ("status", "encryption", "hash", "auth", "dh_group", "capabilities")


def _add_peers(
    peers: dict[str, dict[str, EstablishedPeer]], entries: dict[str, Association]
) -> None:
    for entry in entries.values():
        # A deleted SA stays listed for about a minute, without its I-VRF.
        if entry.get("deleted"):
            continue
        # The output has no state column. An SA without these settings has not
        # finished negotiating.
        if not {"encryption", "auth", "dh_group"} <= entry.keys():
            continue
        settings = cast(
            EstablishedAssociation,
            {key: entry[key] for key in _STABLE_FIELDS if key in entry},
        )
        first, second = sorted((entry["local"], entry["remote"]))
        peer = peers.setdefault(first, {}).setdefault(second, {"associations": []})
        if settings not in peer["associations"]:
            peer["associations"].append(settings)
            # C-id order changes after a rekey.
            peer["associations"].sort(key=repr)


def _established_peers(families: list[Family]) -> EstablishedPeers:
    peers: dict[str, dict[str, EstablishedPeer]] = {}
    vrfs: dict[str, dict[str, dict[str, EstablishedPeer]]] = {}
    for family in families:
        _add_peers(peers, family.get("connections", {}))
        for vrf, entries in family.get("vrfs", {}).items():
            _add_peers(vrfs.setdefault(vrf, {}), entries)
    result = EstablishedPeers()
    if peers:
        result["peers"] = peers
    if named := {vrf: found for vrf, found in vrfs.items() if found}:
        result["vrfs"] = named
    return result


@register(OS.CISCO_IOSXE, "show crypto isakmp sa detail")
class ShowCryptoIsakmpSaDetailParser(
    BaseParser[
        ShowCryptoIsakmpSaDetailResult, "ShowCryptoIsakmpSaDetailResultWithNulls"
    ]
):
    """Parse ISAKMP association details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIsakmpSaDetailResult:
        """Preserve empty family sections alongside populated ones."""
        lines = Lines(command_body(output, cls.command))
        for legend in _LEGEND:
            lines.take(legend)
        result = ShowCryptoIsakmpSaDetailResult()
        if lines.take("IPv4 Crypto ISAKMP SA"):
            result["ipv4_sa"] = _family(lines)
        if lines.take("IPv6 Crypto ISAKMP SA"):
            result["ipv6_sa"] = _family(lines)
        lines.finish()
        if not any(result.values()):
            raise ValueError("No ISAKMP associations found")
        families = [result[key] for key in ("ipv4_sa", "ipv6_sa") if key in result]
        if peers := _established_peers(families):
            result["established_peers"] = peers
        return result
