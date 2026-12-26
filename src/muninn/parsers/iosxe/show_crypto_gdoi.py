"""IOS-XE GDOI group information, registrations, and policies."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    KeyServerAddress,
    Spi,
    fields,
    insert,
    number,
    present,
    timer,
)
from muninn.parsers.iosxe.show_crypto_gdoi_gm import (
    MEMBER_HEADER,
    MemberInformation,
    member_information,
)
from muninn.parsers.iosxe.show_crypto_gdoi_gm_acl import Download
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi import ShowCryptoGdoiResultWithNulls


class CumulativeRekeys(TypedDict, total=False):
    """Rekeys received and acknowledged by the group."""

    total_received: int
    after_latest_register: int
    rekey_acks_sent: int


class KekPolicy(TypedDict, total=False):
    """Key encryption key policy downloaded from the key server."""

    rekey_transport_type: str
    lifetime_seconds: int
    encrypt_algorithm: str
    key_size: int
    sig_hash_algorithm: str
    sig_key_length_bits: int


class IpsecSa(TypedDict, total=False):
    """IPsec association and replay settings for a traffic encryption key."""

    spi_decimal: int
    transform: str
    remaining_key_lifetime_seconds: int | str
    replay_method: str
    replay_window: int
    replay_interval_seconds: int
    tag_method: str
    alg_key_size_bytes: int
    sig_key_size_bytes: int
    encaps: str


class TekPolicy(TypedDict):
    """Traffic encryption keys installed on the listed interfaces."""

    interfaces: dict[InterfaceName, dict[Spi, IpsecSa]]


class Registration(TypedDict):
    """Local group member registration for the policy."""

    reg_gm_local_addr: NotRequired[str]
    client_reg: NotRequired[str]


class Group(TypedDict, total=False):
    """Group configuration and downloaded policy sections."""

    group_identity: str
    group_type: str
    ikev2_profile: str
    crypto_path: str
    key_management_path: str
    rekeys_received: int
    ipsec_sa_direction: str
    group_server_list: list[str]
    member_information: MemberInformation
    rekeys_cumulative: CumulativeRekeys
    downloaded: dict[KeyServerAddress, Download]
    kek_policy: KekPolicy
    tek_policy: TekPolicy
    kgs_policy: Registration
    p2p_policy: Registration


class ShowCryptoGdoiResult(TypedDict):
    """GDOI information by group name."""

    groups: dict[GroupName, Group]


def _kek(lines: GdoiLines) -> KekPolicy:
    return cast(
        KekPolicy,
        fields(
            lines,
            {
                "Rekey Transport Type": "rekey_transport_type",
                "Encrypt Algorithm": "encrypt_algorithm",
                "Sig Hash Algorithm": "sig_hash_algorithm",
            },
            {
                "Lifetime (secs)": "lifetime_seconds",
                "Key Size": "key_size",
                "Sig Key Length (bits)": "sig_key_length_bits",
            },
        ),
    )


def _replay(lines: GdoiLines, sa: IpsecSa) -> None:
    if replay := lines.take(r"Anti-Replay\((.+)\)\s*:\s*(.+?)( sec interval)?"):
        if present(replay[1]):
            sa["replay_method"] = replay[1]
        if present(replay[2]):
            if replay[3]:
                sa["replay_interval_seconds"] = number(replay[2], replay[0])
            else:
                sa["replay_window"] = number(replay[2], replay[0])


def _association(lines: GdoiLines, spi: re.Match[str]) -> IpsecSa:
    sa: IpsecSa = {}
    if present(spi[2]):
        sa["spi_decimal"] = number(spi[2], spi[0])
    if transform := lines.value(r"transform:\s*(.+)"):
        sa["transform"] = transform
    lifetime = lines.take(r"sa timing:remaining key lifetime \(sec\):\s*\((.+)\)")
    if lifetime and present(lifetime[1]):
        sa["remaining_key_lifetime_seconds"] = timer(lifetime[1], lifetime[0])
    _replay(lines, sa)
    if tag := lines.value(r"tag method\s*:\s*(.+)"):
        sa["tag_method"] = tag
    if (size := lines.number(r"alg key size:\s*(.+) \(bytes\)")) is not None:
        sa["alg_key_size_bytes"] = size
    if (size := lines.number(r"sig key size:\s*(.+) \(bytes\)")) is not None:
        sa["sig_key_size_bytes"] = size
    if encaps := lines.value(r"encaps:\s*(.+)"):
        sa["encaps"] = encaps
    return sa


def _tek(lines: GdoiLines) -> TekPolicy:
    interfaces: dict[str, dict[str, IpsecSa]] = {}
    while interface := lines.take(rf"({INTERFACE_NAME}):"):
        name = canonical_interface_name(interface[1], os=OS.CISCO_IOSXE)
        sas: dict[str, IpsecSa] = {}
        while lines.take(r"IPsec SA:"):
            spi = lines.expect(r"spi:\s*(0x[\da-fA-F]+)\((.+)\)")
            insert(sas, spi[1], _association(lines, spi), spi[0])
        if not sas:
            raise ValueError(f"Missing IPsec SA for {name}: {lines.next_line}")
        insert(interfaces, name, sas, interface[0])
    if not interfaces:
        raise ValueError(f"Missing TEK interface: {lines.next_line}")
    return {"interfaces": interfaces}


def _registration(lines: GdoiLines) -> Registration | None:
    row = lines.take(r"REG_GM:\s+local_addr\b(.*?)(?:\s+\(client_reg\b\s*(.*)\))?")
    if not row:
        return None
    registration = Registration()
    if present(row[1].strip()):
        registration["reg_gm_local_addr"] = row[1].strip()
    if row[2] and present(row[2]):
        registration["client_reg"] = row[2]
    return registration


def _policies(lines: GdoiLines, group: Group) -> None:
    while server := lines.take(r"ACL Downloaded From KS (\S+):"):
        rules: list[str] = []
        while rule := lines.take(r"access-list\s+(\S+\s+\S+\s+\S+\s+.+)"):
            rules.append(" ".join(rule[1].split()))
        if not rules:
            raise ValueError(f"Missing downloaded ACL: {lines.next_line}")
        policy = Download(policy="\n".join(rules))
        insert(group.setdefault("downloaded", {}), server[1], policy, server[0])
    if lines.take(r"KEK POLICY:"):
        group["kek_policy"] = _kek(lines)
    if lines.take(r"TEK POLICY for the current KS-Policy ACEs Downloaded:"):
        group["tek_policy"] = _tek(lines)
    if lines.take("KGS POLICY:") and (kgs := _registration(lines)):
        group["kgs_policy"] = kgs
    if lines.take("P2P POLICY:") and (p2p := _registration(lines)):
        group["p2p_policy"] = p2p


def _group(lines: GdoiLines, name: str) -> Group:
    group = cast(
        Group,
        fields(
            lines,
            {
                "Group Identity": "group_identity",
                "Group Type": "group_type",
                "IKEv2 Profile": "ikev2_profile",
                "Crypto Path": "crypto_path",
                "Key Management Path": "key_management_path",
                "IPSec SA Direction": "ipsec_sa_direction",
            },
            {"Rekeys received": "rekeys_received"},
        ),
    )
    if servers := lines.value(r"Group Server list\s*:\s*(.+)"):
        group["group_server_list"] = servers.split()
    if header := lines.take(MEMBER_HEADER):
        if header[1] != name:
            raise ValueError(f"Mismatched group: {header[0]}")
        group["member_information"] = member_information(lines)
    if lines.take("Rekeys cumulative"):
        group["rekeys_cumulative"] = cast(
            CumulativeRekeys,
            fields(
                lines,
                {},
                {
                    "Total received": "total_received",
                    "After latest register": "after_latest_register",
                    "Rekey Acks sents": "rekey_acks_sent",
                },
            ),
        )
    _policies(lines, group)
    if not group:
        raise ValueError(f"Missing information for {name}: {lines.next_line}")
    return group


@register(
    OS.CISCO_IOSXE,
    r"show crypto gdoi group (?P<group>[^\s|]+)",
    doc_template="show crypto gdoi group <group>",
)
@register(OS.CISCO_IOSXE, "show crypto gkm")
@register(OS.CISCO_IOSXE, "show crypto gdoi detail")
@register(OS.CISCO_IOSXE, "show crypto gdoi")
class ShowCryptoGdoiParser(
    BaseParser[ShowCryptoGdoiResult, "ShowCryptoGdoiResultWithNulls"]
):
    """Parse IOS-XE show crypto gdoi output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiResult:
        """Keep group and member SA directions in their respective sections."""
        lines = GdoiLines(output, r"show crypto (?:gdoi(?: detail| group \S+)?|gkm)")
        lines.take("GROUP INFORMATION")
        groups: dict[str, Group] = {}
        while lines.next_line:
            header = lines.expect(r"Group Name\s*:\s*(\S+)")
            insert(groups, header[1], _group(lines, header[1]), header[0])
        if not groups:
            raise ValueError("No GDOI groups")
        return {"groups": groups}
