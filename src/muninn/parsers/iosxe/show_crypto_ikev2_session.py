"""Parse IOS-XE IKEv2 sessions and child SAs."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    TypeVar,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_crypto_ikev2_sa import (
    Tunnel,
    family_sections,
    parse_tunnels,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_session import (
        ShowCryptoIkev2SessionResultWithNulls,
    )

LocalSelector = Annotated[
    str, SchemaDoc("Local traffic selector as a range of address and port pairs.")
]
TunnelId = Annotated[str, SchemaDoc("IKEv2 tunnel ID.")]
InboundSpi = Annotated[
    str, SchemaDoc("Inbound ESP security parameter index in hexadecimal.")
]
OutboundSpi = Annotated[
    str, SchemaDoc("Outbound ESP security parameter index in hexadecimal.")
]
SessionId = Annotated[str, SchemaDoc("IKEv2 session ID.")]
LocalAddress = Annotated[str, SchemaDoc("Local IP address without the port.")]
RemoteAddress = Annotated[str, SchemaDoc("Remote IP address without the port.")]


class ChildSa(TypedDict):
    """Selectors and transforms sharing an ESP SPI pair."""

    selectors: NotRequired[dict[LocalSelector, list[str]]]
    local_selectors: NotRequired[list[str]]
    remote_selectors: NotRequired[list[str]]
    ah_spi_in: NotRequired[str]
    ah_spi_out: NotRequired[str]
    cpi_in: NotRequired[str]
    cpi_out: NotRequired[str]
    encryption: NotRequired[str]
    key_size: NotRequired[int]
    ah_hmac: NotRequired[str]
    esp_hmac: NotRequired[str]
    compression: NotRequired[str]
    mode: NotRequired[str]


class Session(TypedDict):
    """Session counters and associations."""

    status: str
    ike_count: int
    child_count: int
    tunnels: dict[TunnelId, Tunnel]
    child_sas: NotRequired[dict[InboundSpi, dict[OutboundSpi, ChildSa]]]


class IkeSettings(TypedDict):
    """Negotiated IKE SA settings that stay the same after a rekey."""

    encryption: str
    key_size: NotRequired[int]
    prf: str
    hash: NotRequired[str]
    dh_group: int
    auth_sign: str
    auth_verify: str
    lifetime_seconds: int


class ChildSettings(TypedDict):
    """Child SA selectors and transforms that stay the same after a rekey."""

    selectors: NotRequired[dict[LocalSelector, list[str]]]
    local_selectors: NotRequired[list[str]]
    remote_selectors: NotRequired[list[str]]
    encryption: NotRequired[str]
    key_size: NotRequired[int]
    ah_hmac: NotRequired[str]
    esp_hmac: NotRequired[str]
    compression: NotRequired[str]
    mode: NotRequired[str]


class EstablishedPeer(TypedDict):
    """Distinct values across concurrent sessions and SAs for two addresses."""

    statuses: list[str]
    ike_sas: list[IkeSettings]
    child_sas: NotRequired[list[ChildSettings]]


class ShowCryptoIkev2SessionResult(TypedDict):
    """Sessions by inside VRF, family and session ID."""

    established_peers: NotRequired[
        dict[
            VrfName,
            dict[
                AddressFamily, dict[LocalAddress, dict[RemoteAddress, EstablishedPeer]]
            ],
        ]
    ]
    vrfs: dict[VrfName, dict[AddressFamily, dict[SessionId, Session]]]


_SESSION = re.compile(
    r"Session-id:(\d+), Status: *([^,]+), IKE count:(\d+), CHILD count:(\d+)"
)
_RANGE = r"\S+/\d+ - \S+/\d+"
_PAIR = re.compile(rf"({_RANGE}) -> ({_RANGE})")
_SINGLE = re.compile(rf"(local|remote) selector ({_RANGE})")
_SPI = re.compile(r"ESP spi in/out: (0x[\da-fA-F]+)/(0x[\da-fA-F]+)")


def _child_field(child: ChildSa, line: str) -> None:
    if pair := _PAIR.fullmatch(line):
        child.setdefault("selectors", {}).setdefault(pair[1], []).append(pair[2])
    elif single := _SINGLE.fullmatch(line):
        if single[1] == "local":
            child.setdefault("local_selectors", []).append(single[2])
        else:
            child.setdefault("remote_selectors", []).append(single[2])
    else:
        _child_transform(child, line)


def _child_transform(child: ChildSa, line: str) -> None:
    if ah := re.fullmatch(r"AH spi in/out: (\S+)/(\S+)", line):
        child["ah_spi_in"], child["ah_spi_out"] = ah[1], ah[2]
    elif cpi := re.fullmatch(r"CPI in/out: (\S+)/(\S+)", line):
        child["cpi_in"], child["cpi_out"] = cpi[1], cpi[2]
    elif encr := re.fullmatch(r"Encr: (\S+), keysize: (\d+), esp_hmac: (\S+)", line):
        child["encryption"] = encr[1]
        child["key_size"] = int(encr[2])
        if encr[3].lower() not in {"none", "-", "n/a"}:
            child["esp_hmac"] = encr[3]
    elif mode := re.fullmatch(r"ah_hmac: (\S+), comp: (\S+), mode (\S+)", line):
        if mode[1].lower() not in {"none", "-", "n/a"}:
            child["ah_hmac"] = mode[1]
        if mode[2].lower() not in {"none", "-", "n/a"}:
            child["compression"] = mode[2]
        child["mode"] = mode[3]
    elif line.startswith(("AH spi in/out:", "CPI in/out:", "Encr:", "ah_hmac:")):
        raise ValueError("Invalid child SA transform")


def _children(lines: list[str], starts: list[int]) -> dict[str, dict[str, ChildSa]]:
    children: dict[str, dict[str, ChildSa]] = {}
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=False):
        block = lines[start:end]
        block[0] = block[0].removeprefix("Child sa:").strip()
        spis = [line for line in block if line.startswith("ESP spi in/out:")]
        if len(spis) != 1 or not (spi := _SPI.fullmatch(spis[0])):
            raise ValueError("Missing or ambiguous child SA ESP SPI pair")
        child = children.setdefault(spi[1], {}).setdefault(spi[2], ChildSa())
        for line in block:
            if line in {
                "local selector -> remote selector",
                "local selector -> remote_selector",
            }:
                continue
            if line.startswith(
                ("local selector", "remote selector")
            ) and not _SINGLE.fullmatch(line):
                raise ValueError("Invalid child SA selector")
            if re.match(
                r"[0-9a-fA-F]*[.:][0-9a-fA-F:.]*/", line
            ) and not _PAIR.fullmatch(line):
                raise ValueError("Invalid child SA selector pair")
            _child_field(child, line)
    return children


def _session(lines: list[str]) -> tuple[str, str, Session]:
    header = _SESSION.fullmatch(lines[0])
    if not header:
        raise ValueError("Malformed IKEv2 session header")
    starts = [i for i, line in enumerate(lines) if line.startswith("Child sa:")]
    vrfs = parse_tunnels(lines[: starts[0]] if starts else lines)
    if len(vrfs) != 1:
        raise ValueError("Missing or ambiguous IKEv2 session tunnels")
    vrf, tunnels = next(iter(vrfs.items()))
    session = Session(
        status=header[2],
        ike_count=int(header[3]),
        child_count=int(header[4]),
        tunnels=tunnels,
    )
    if starts or session["child_count"] == 0:
        session["child_sas"] = _children(lines, starts)
    return vrf, header[1], session


_T = TypeVar("_T")


def _add_distinct(values: list[_T], value: _T) -> None:
    if value not in values:
        values.append(value)
        # Tunnel IDs and SPIs change after a rekey, and so does the printed order.
        values.sort(key=repr)


def _add_peers(peers: dict[str, dict[str, EstablishedPeer]], session: Session) -> None:
    for tunnel in session["tunnels"].values():
        if tunnel["status"] != "READY":
            continue
        peer = peers.setdefault(tunnel["local"]["address"], {}).setdefault(
            tunnel["remote"]["address"], EstablishedPeer(statuses=[], ike_sas=[])
        )
        _add_distinct(peer["statuses"], session["status"])
        ike = {k: v for k, v in tunnel.items() if k in IkeSettings.__annotations__}
        _add_distinct(peer["ike_sas"], cast(IkeSettings, ike))
        for outbound in session.get("child_sas", {}).values():
            for sa in outbound.values():
                child = {
                    k: v for k, v in sa.items() if k in ChildSettings.__annotations__
                }
                _add_distinct(
                    peer.setdefault("child_sas", []), cast(ChildSettings, child)
                )


def _established_peers(
    vrfs: dict[str, dict[str, dict[str, Session]]],
) -> dict[str, dict[str, dict[str, dict[str, EstablishedPeer]]]]:
    result: dict[str, dict[str, dict[str, dict[str, EstablishedPeer]]]] = {}
    for vrf, families in vrfs.items():
        for family, sessions in families.items():
            peers: dict[str, dict[str, EstablishedPeer]] = {}
            for session in sessions.values():
                _add_peers(peers, session)
            if peers:
                result.setdefault(vrf, {})[family] = peers
    return result


@register(OS.CISCO_IOSXE, "show crypto ikev2 session")
class ShowCryptoIkev2SessionParser(
    BaseParser[ShowCryptoIkev2SessionResult, "ShowCryptoIkev2SessionResultWithNulls"]
):
    """Read IKEv2 sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VPN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2SessionResult:
        """Keep session counters separate from tunnel identifiers."""
        result = ShowCryptoIkev2SessionResult(vrfs={})
        for family, lines in family_sections(output).items():
            starts = [
                i for i, line in enumerate(lines) if line.startswith("Session-id:")
            ]
            for start, end in zip(starts, [*starts[1:], len(lines)], strict=False):
                vrf, key, session = _session(lines[start:end])
                sessions = result["vrfs"].setdefault(vrf, {}).setdefault(family, {})
                if key in sessions:
                    raise ValueError("Duplicate IKEv2 session")
                sessions[key] = session
        if not result["vrfs"]:
            raise ValueError("No IKEv2 sessions found")
        if peers := _established_peers(result["vrfs"]):
            result["established_peers"] = peers
        return result
