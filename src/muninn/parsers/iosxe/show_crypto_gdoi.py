"""IOS-XE GDOI group information, registrations, and policies."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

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
    is_member_row,
    join_member_rows,
    member_information,
)
from muninn.parsers.iosxe.show_crypto_gdoi_gm_acl import (
    Download,
    acl_rule,
    join_acl_rows,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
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


SaNumber = Annotated[str, SchemaDoc("IPsec SA number within the group.")]


class Rekey(TypedDict, total=False):
    """Timers within a rekey or retransmit section."""

    remaining_lifetime_seconds: int | str
    time_to_rekey_seconds: int | str
    acknowledgement_cfg: str


class ServerSa(TypedDict, total=False):
    """Profile, rekey settings, and configured ACL for a key server SA."""

    ipsec_sa_rekey_lifetime_seconds: int | str
    profile_name: str
    replay_method: str
    replay_window_size: int
    tagging_method: str
    sa_rekey: Rekey
    acl_configured: str


class Group(TypedDict, total=False):
    """Group configuration and downloaded policy sections."""

    rekey_transport_type: str
    re_auth_on_new_crl: str
    group_members: int
    ip_d3p_window: str
    pfs: str
    split_resiliency_factor: int
    ckm_status: str
    group_rekey_lifetime_seconds: int | str
    group_rekey: Rekey
    rekey_retransmit_period_seconds: int | str
    rekey_retransmit_attempts: int
    group_retransmit: Rekey
    ipsec_sas: dict[SaNumber, ServerSa]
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


_GROUP_TEXT = {
    "Group Identity": "group_identity",
    "Group Type": "group_type",
    "IKEv2 Profile": "ikev2_profile",
    "Crypto Path": "crypto_path",
    "Key Management Path": "key_management_path",
    "IPSec SA Direction": "ipsec_sa_direction",
    "Re-auth on new CRL": "re_auth_on_new_crl",
    "IP D3P Window": "ip_d3p_window",
    "PFS": "pfs",
    "CKM status": "ckm_status",
}
_GROUP_NUMBERS = {
    "Group Members": "group_members",
    "Split Resiliency Factor": "split_resiliency_factor",
    "Rekeys received": "rekeys_received",
}
_REKEY_TIMERS = {
    "Remaining Lifetime": "remaining_lifetime_seconds",
    "Time to Rekey": "time_to_rekey_seconds",
}
_SA_TEXT = {
    "Profile Name": "profile_name",
    "Replay method": "replay_method",
    "Tagging method": "tagging_method",
}
_CUMULATIVE = {
    "Total received": "total_received",
    "After latest register": "after_latest_register",
    "Rekey Acks sents": "rekey_acks_sent",
}
_KEK_TEXT = {
    "Rekey Transport Type": "rekey_transport_type",
    "Encrypt Algorithm": "encrypt_algorithm",
    "Sig Hash Algorithm": "sig_hash_algorithm",
}
_KEK_NUMBERS = {
    "Lifetime (secs)": "lifetime_seconds",
    "Key Size": "key_size",
    "Sig Key Length (bits)": "sig_key_length_bits",
}
_LABELS = (
    _GROUP_TEXT.keys()
    | _GROUP_NUMBERS.keys()
    | _REKEY_TIMERS.keys()
    | _SA_TEXT.keys()
    | _CUMULATIVE.keys()
    | _KEK_TEXT.keys()
    | _KEK_NUMBERS.keys()
    | {
        "Group Name",
        "Group Server list",
        "Group Rekey Lifetime",
        "Acknowledgement Cfg",
        "Rekey Retransmit Period",
        "Rekey Retransmit Attempts",
        "IPSec SA Number",
        "IPSec SA Rekey Lifetime",
        "Replay Window Size",
        "ACL Configured",
        "KEK POLICY",
        "TEK POLICY for the current KS-Policy ACEs Downloaded",
        "IPsec SA",
        "spi",
        "transform",
        "sa timing",
        "tag method",
        "alg key size",
        "sig key size",
        "encaps",
        "KGS POLICY",
        "P2P POLICY",
        "REG_GM",
    }
)


def _group_row(row: str) -> bool:
    """Ignore unrelated diagnostics without interrupting ordered sections."""
    return (
        row in {"Group Rekey", "Group Retransmit", "SA Rekey", "Rekeys cumulative"}
        or row.partition(":")[0].rstrip() in _LABELS
        or row.startswith(("ACL Downloaded From KS ", "Anti-Replay("))
        or re.match(r"access-list\b", row) is not None
        or re.fullmatch(rf"{INTERFACE_NAME}:", row) is not None
        or is_member_row(row)
    )


def _rekey(lines: GdoiLines) -> Rekey:
    return cast(
        Rekey,
        fields(
            lines, {"Acknowledgement Cfg": "acknowledgement_cfg"}, timers=_REKEY_TIMERS
        ),
    )


def _server_sa(lines: GdoiLines) -> ServerSa:
    sa = cast(
        ServerSa,
        fields(
            lines,
            _SA_TEXT,
            {"Replay Window Size": "replay_window_size"},
            timers={"IPSec SA Rekey Lifetime": "ipsec_sa_rekey_lifetime_seconds"},
        ),
    )
    if lines.take("SA Rekey"):
        sa["sa_rekey"] = _rekey(lines)
    if acl := lines.value(r"ACL Configured\s*:\s*(.*)"):
        match = re.fullmatch(r"access-list\s+(\S+)", acl)
        if not match:
            raise ValueError(f"Invalid ACL Configured: {acl}")
        if present(match[1]):
            sa["acl_configured"] = match[1]
    return sa


def _server_policy(lines: GdoiLines, group: Group) -> None:
    if lines.take("Group Rekey"):
        group["group_rekey"] = _rekey(lines)
    group.update(
        cast(
            Group,
            fields(
                lines,
                {},
                {"Rekey Retransmit Attempts": "rekey_retransmit_attempts"},
                timers={"Rekey Retransmit Period": "rekey_retransmit_period_seconds"},
            ),
        )
    )
    if lines.take("Group Retransmit"):
        group["group_retransmit"] = _rekey(lines)
    while row := lines.take(r"IPSec SA Number\s*:\s*(\d+)"):
        insert(group.setdefault("ipsec_sas", {}), row[1], _server_sa(lines), row[0])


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
        while rule := lines.take(r"access-list\b\s*(.*)"):
            rules.append(acl_rule(rule[1], rule[0]))
        if not rules:
            raise ValueError(f"Missing downloaded ACL: {lines.next_line}")
        policy = Download(policy="\n".join(rules))
        insert(group.setdefault("downloaded", {}), server[1], policy, server[0])
    if lines.take(r"KEK POLICY:"):
        group["kek_policy"] = cast(KekPolicy, fields(lines, _KEK_TEXT, _KEK_NUMBERS))
    if lines.take(r"TEK POLICY for the current KS-Policy ACEs Downloaded:"):
        group["tek_policy"] = _tek(lines)
    if lines.take("KGS POLICY:") and (kgs := _registration(lines)):
        group["kgs_policy"] = kgs
    if lines.take("P2P POLICY:") and (p2p := _registration(lines)):
        group["p2p_policy"] = p2p


def _group(lines: GdoiLines, header: re.Match[str]) -> Group:
    name, transport = header.groups()
    group = cast(
        Group,
        fields(
            lines,
            _GROUP_TEXT,
            _GROUP_NUMBERS,
            timers={"Group Rekey Lifetime": "group_rekey_lifetime_seconds"},
        ),
    )
    if transport and present(transport):
        group["rekey_transport_type"] = transport
    _server_policy(lines, group)
    if servers := lines.value(r"Group Server list\s*:\s*(.+)"):
        group["group_server_list"] = servers.split()
    if member := lines.take(MEMBER_HEADER):
        if member[1] != name:
            raise ValueError(f"Mismatched group: {member[0]}")
        group["member_information"] = member_information(lines)
    if lines.take("Rekeys cumulative"):
        group["rekeys_cumulative"] = cast(
            CumulativeRekeys,
            fields(lines, {}, _CUMULATIVE),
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
        output = re.sub(
            r"(Group Name\s*:\s*\S+)[ \t]*\r?\n\s*(?=\(\S+\))", r"\1 ", output
        )
        lines = GdoiLines(
            join_acl_rows(join_member_rows(output)),
            r"show crypto (?:gdoi(?: detail| group \S+)?|gkm)",
        )
        lines.rows = deque(filter(_group_row, lines.rows))
        groups: dict[str, Group] = {}
        while lines.next_line:
            header = lines.expect(r"Group Name\s*:\s*(\S+)(?:\s+\((.+)\))?")
            insert(groups, header[1], _group(lines, header), header[0])
        if not groups:
            raise ValueError("No GDOI groups")
        return {"groups": groups}
