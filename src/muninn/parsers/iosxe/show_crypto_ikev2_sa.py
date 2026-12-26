"""Parse IOS-XE IKEv2 associations, including session tunnel blocks."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    IPV4_ADDRESS,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_sa import ShowCryptoIkev2SaResultWithNulls

SubnetAddress = Annotated[
    str, SchemaDoc("Remote IPv4 subnet address without the mask.")
]
TunnelId = Annotated[str, SchemaDoc("IKEv2 tunnel ID.")]


class Endpoint(TypedDict):
    """One side of an IKE exchange."""

    address: str
    port: int
    spi: NotRequired[str]
    id: NotRequired[str]
    system_id: NotRequired[str]
    request_message_id: NotRequired[int]
    next_message_id: NotRequired[int]
    requests_queued: NotRequired[int]
    window: NotRequired[int]


class Tunnel(TypedDict):
    """IKEv2 tunnel parameters and optional negotiation details."""

    local: Endpoint
    remote: Endpoint
    fvrf: NotRequired[str]
    status: str
    encryption: str
    key_size: NotRequired[int]
    prf: str
    hash: NotRequired[str]
    dh_group: int
    auth_sign: str
    auth_verify: str
    qr: NotRequired[bool]
    flags: NotRequired[list[str]]
    lifetime_seconds: int
    active_seconds: int
    ce_id: NotRequired[int]
    session_id: NotRequired[int]
    pqc_key_exchange: NotRequired[str]
    status_description: NotRequired[str]
    dpd_seconds: NotRequired[int]
    dpd_retry: NotRequired[int]
    fragmentation_configured: NotRequired[bool]
    dynamic_route_update: NotRequired[str]
    extended_authentication_configured: NotRequired[bool]
    nat_t: NotRequired[str]
    cisco_trust_security_sgt: NotRequired[str]
    initiator: NotRequired[str]
    pushed_ip_address: NotRequired[str]
    remote_subnets: NotRequired[dict[SubnetAddress, str]]
    peer_type: NotRequired[str]
    quantum_encryption: NotRequired[str]


class ShowCryptoIkev2SaResult(TypedDict):
    """Associations by inside VRF, address family and tunnel ID."""

    vrfs: dict[VrfName, dict[AddressFamily, dict[TunnelId, Tunnel]]]


_ROW = re.compile(r"(\d+) (?:(\S+/\d+) (\S+/\d+) )?([^ /]+)/([^ /]+) (\S+)")
_ENCRYPTION = re.compile(
    r"Encr: ([^,]+)(?:, keysize: (\d+))?, PRF: ([^,]+), Hash: ([^,]+), DH Grp: *(\d+), "
    r"Auth sign: ([^,]+), Auth verify: ([^,]+)(?:, (.+))?"
)
_LIFE = re.compile(r"Life/Active Time: (\d+)/(\d+) sec")
_SUBNET = re.compile(rf"({IPV4_ADDRESS}) ({IPV4_ADDRESS})")
_PAIR = re.compile(
    r"Local (spi|Sys Id|req msg id|next msg id|req queued|window): "
    r"(\S+) Remote \1: (\S+)"
)


def _endpoint(value: str) -> Endpoint:
    address, _, port = value.rpartition("/")
    return Endpoint(address=address, port=int(port))


def _set_endpoint(endpoint: Endpoint, label: str, value: str) -> None:
    if label == "spi":
        endpoint["spi"] = value
    elif label == "Sys Id":
        endpoint["system_id"] = value
    elif label == "req msg id":
        endpoint["request_message_id"] = int(value)
    elif label == "next msg id":
        endpoint["next_message_id"] = int(value)
    elif label == "req queued":
        endpoint["requests_queued"] = int(value)
    elif label == "window":
        endpoint["window"] = int(value)


def _dpd(tunnel: Tunnel, line: str) -> None:
    dpd = re.fullmatch(r"DPD configured for (\d+) seconds, retry (\d+)", line)
    if not dpd:
        raise ValueError("Invalid DPD settings")
    tunnel["dpd_seconds"] = int(dpd[1])
    tunnel["dpd_retry"] = int(dpd[2])


def _negotiation(tunnel: Tunnel, line: str) -> None:
    if line.startswith("DPD configured for "):
        _dpd(tunnel, line)
    elif line in {"Fragmentation configured.", "Fragmentation not configured."}:
        tunnel["fragmentation_configured"] = "not" not in line
    elif line in {
        "Extended Authentication configured.",
        "Extended Authentication not configured.",
    }:
        tunnel["extended_authentication_configured"] = "not" not in line
    elif line.startswith("Dynamic Route Update: "):
        tunnel["dynamic_route_update"] = line.split(": ", 1)[1]
    elif line.startswith("NAT-T is "):
        tunnel["nat_t"] = line.removeprefix("NAT-T is ")
    elif line.startswith("Cisco Trust Security SGT is "):
        tunnel["cisco_trust_security_sgt"] = line.removeprefix(
            "Cisco Trust Security SGT is "
        )
    elif line.startswith("Initiator of SA : "):
        tunnel["initiator"] = line.split()[-1]
    elif line.startswith(
        ("Quantum Resistance ", "Quantum-Safe Encryption ", "Quantum-safe Encryption ")
    ):
        tunnel["quantum_encryption"] = line


def _detail(tunnel: Tunnel, line: str) -> None:
    if pair := _PAIR.fullmatch(line):
        _set_endpoint(tunnel["local"], pair[1], pair[2])
        _set_endpoint(tunnel["remote"], pair[1], pair[3])
    elif line.startswith("Local id: "):
        tunnel["local"]["id"] = line.removeprefix("Local id: ")
    elif line.startswith("Remote id: "):
        tunnel["remote"]["id"] = line.removeprefix("Remote id: ")
    elif line.startswith("Status Description: "):
        tunnel["status_description"] = line.removeprefix("Status Description: ")
    elif line.startswith("Pushed IP address: "):
        tunnel["pushed_ip_address"] = line.split()[-1]
    elif line.startswith("PEER TYPE: "):
        tunnel["peer_type"] = line.removeprefix("PEER TYPE: ")
    elif line.startswith("PQC Key Exchange: "):
        tunnel["pqc_key_exchange"] = line.removeprefix("PQC Key Exchange: ")
    else:
        _negotiation(tunnel, line)


def _tunnel(row: re.Match[str], lines: list[str]) -> Tunnel:
    local, remote = row[2], row[3]
    encr = life = None
    for line in lines:
        if line.startswith("Encr:"):
            encr = _ENCRYPTION.fullmatch(line)
        elif line.startswith("Life/Active Time:"):
            life = _LIFE.fullmatch(line)
        elif endpoint := re.fullmatch(r"Local (\S+/\d+)", line):
            local = endpoint[1]
        elif endpoint := re.fullmatch(r"Remote (\S+/\d+)", line):
            remote = endpoint[1]
    if not (encr and life and local and remote):
        raise ValueError("Incomplete IKEv2 tunnel")
    tunnel = Tunnel(
        local=_endpoint(local),
        remote=_endpoint(remote),
        status=row[6],
        encryption=encr[1],
        prf=encr[3],
        dh_group=int(encr[5]),
        auth_sign=encr[6],
        auth_verify=encr[7],
        lifetime_seconds=int(life[1]),
        active_seconds=int(life[2]),
    )
    if row[4].lower() not in {"none", "-"}:
        tunnel["fvrf"] = row[4]
    _encryption_options(tunnel, encr)
    return tunnel


def _encryption_options(tunnel: Tunnel, encr: re.Match[str]) -> None:
    if encr[2] is not None:
        tunnel["key_size"] = int(encr[2])
    if encr[4].lower() not in {"none", "-", "n/a"}:
        tunnel["hash"] = encr[4]
    if encr[8]:
        flags = encr[8].split(", ")
        if any(flag.upper() == "QR" for flag in flags):
            tunnel["qr"] = True
        if other := [
            flag for flag in flags if flag.lower() not in {"qr", "-", "n/a", "none"}
        ]:
            tunnel["flags"] = other


def _details(tunnel: Tunnel, lines: list[str]) -> None:
    in_subnets = False
    for line in lines:
        if line == "Remote subnets:":
            in_subnets = True
        elif in_subnets and re.match(rf"{IPV4_ADDRESS}(?: |$)", line):
            subnet = _SUBNET.fullmatch(line)
            subnets = tunnel.setdefault("remote_subnets", {})
            if not subnet or subnet[1] in subnets:
                raise ValueError("Invalid or duplicate IKEv2 remote subnet")
            subnets[subnet[1]] = subnet[2]
        elif line.startswith("CE id:"):
            ids = re.fullmatch(r"CE id: (\d+), Session-id: (\d+)", line)
            if not ids:
                raise ValueError("Invalid IKEv2 session identifiers")
            tunnel["ce_id"] = int(ids[1])
            tunnel["session_id"] = int(ids[2])
        elif line.startswith(
            (
                "Local spi:",
                "Local req ",
                "Local next ",
                "Local window:",
                "Local Sys Id:",
            )
        ) and not _PAIR.fullmatch(line):
            raise ValueError("Malformed IKEv2 endpoint details")
        else:
            _detail(tunnel, line)


def parse_tunnels(lines: list[str]) -> dict[str, dict[str, Tunnel]]:
    """Read tunnel tables within one address family."""
    vrfs: dict[str, dict[str, Tunnel]] = {}
    starts = [i for i, line in enumerate(lines) if line.startswith("Tunnel-id ")]
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=False):
        block = lines[start + 1 : end]
        rows = [row for line in block if (row := _ROW.fullmatch(line))]
        if len(rows) != 1:
            raise ValueError("Missing or ambiguous IKEv2 tunnel row")
        row = rows[0]
        tunnels = vrfs.setdefault(
            row[5] if row[5].lower() not in {"none", "-"} else "default", {}
        )
        if row[1] in tunnels:
            raise ValueError("Duplicate IKEv2 tunnel ID")
        tunnel = _tunnel(row, block)
        _details(tunnel, block)
        tunnels[row[1]] = tunnel
    return vrfs


def family_sections(output: str) -> dict[str, list[str]]:
    """Separate address families, including IPv4 captures without headings."""
    sections: dict[str, list[str]] = {}
    family = "IPv4"
    for raw in output.splitlines():
        line = " ".join(raw.split())
        if header := re.fullmatch(r"(IPv[46]) Crypto IKEv2 (?:SA|Session)", line):
            family = header[1]
        elif line:
            sections.setdefault(family, []).append(line)
    return sections


@register(
    OS.CISCO_IOSXE,
    rf"show crypto ikev2 sa local (?P<local>{IPV4_ADDRESS}) detail",
    doc_template="show crypto ikev2 sa local <local> detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show crypto ikev2 sa remote (?P<remote>{IPV4_ADDRESS}) detail",
    doc_template="show crypto ikev2 sa remote <remote> detail",
)
@register(OS.CISCO_IOSXE, rf"show crypto ikev2 sa remote (?P<remote>{IPV4_ADDRESS})")
@register(OS.CISCO_IOSXE, rf"show crypto ikev2 sa local (?P<local>{IPV4_ADDRESS})")
@register(OS.CISCO_IOSXE, "show crypto ikev2 sa")
@register(OS.CISCO_IOSXE, "show crypto ikev2 sa detail")
class ShowCryptoIkev2SaParser(
    BaseParser[ShowCryptoIkev2SaResult, "ShowCryptoIkev2SaResultWithNulls"]
):
    """Read summary and detailed IKEv2 SAs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VPN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2SaResult:
        """Group associations by inside VRF and family."""
        result = ShowCryptoIkev2SaResult(vrfs={})
        for family, lines in family_sections(output).items():
            for vrf, tunnels in parse_tunnels(lines).items():
                result["vrfs"].setdefault(vrf, {})[family] = tunnels
        if not result["vrfs"]:
            raise ValueError("No IKEv2 tunnels found")
        return result
