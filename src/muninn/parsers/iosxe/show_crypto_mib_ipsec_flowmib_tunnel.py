"""Parse IOS-XE `show crypto mib ipsec flowmib tunnel` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import has_value
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_mib_ipsec_flowmib_tunnel import (
        ShowCryptoMibIpsecFlowmibTunnelResultWithNulls,
    )


TunnelIndex = Annotated[str, SchemaDoc("IPsec tunnel index.")]


class Tunnel(TypedDict):
    """Flow MIB tunnel fields."""

    local_address: NotRequired[str]
    remote_address: NotRequired[str]
    ipsec_keying: NotRequired[str]
    encapsulation_mode: NotRequired[int]
    lifetime_kb: NotRequired[int]
    lifetime_seconds: NotRequired[int]
    active_time: NotRequired[str]
    lifetime_threshold_kb: NotRequired[int]
    lifetime_threshold_seconds: NotRequired[int]
    total_number_of_refreshes: NotRequired[int]
    expired_sa_instances: NotRequired[int]
    current_sa_instances: NotRequired[int]
    in_sa_dh_group: NotRequired[str]
    in_sa_encrypt_algorithm: NotRequired[str]
    in_sa_ah_auth_algorithm: NotRequired[str]
    in_sa_esp_auth_algorithm: NotRequired[str]
    in_sa_uncompress_algorithm: NotRequired[str]
    out_sa_dh_group: NotRequired[str]
    out_sa_encryption_algorithm: NotRequired[str]
    out_sa_auth_algorithm: NotRequired[str]
    out_sa_esp_auth_algorithm: NotRequired[str]
    out_sa_uncompress_algorithm: NotRequired[str]
    in_octets: NotRequired[int]
    decompressed_octets: NotRequired[list[int]]
    in_packets: NotRequired[int]
    in_drops: NotRequired[int]
    in_replay_drops: NotRequired[int]
    in_authentications: NotRequired[int]
    in_authentication_failures: NotRequired[int]
    in_decrypts: NotRequired[int]
    in_decrypt_failures: NotRequired[int]
    out_octets: NotRequired[int]
    out_uncompressed_octets: NotRequired[list[int]]
    out_packets: NotRequired[int]
    out_drops: NotRequired[int]
    out_authentications: NotRequired[int]
    out_authentication_failures: NotRequired[int]
    out_encryptions: NotRequired[int]
    out_encryption_failures: NotRequired[int]
    compressed_octets: NotRequired[int]


class ShowCryptoMibIpsecFlowmibTunnelResult(TypedDict):
    """IPsec tunnels by VRF and index."""

    vrfs: dict[VrfName, dict[TunnelIndex, Tunnel]]


_FIELDS = {
    "Local address": "local_address",
    "Remote address": "remote_address",
    "IPSEC keying": "ipsec_keying",
    "Encapsulation mode": "encapsulation_mode",
    "Lifetime (KB)": "lifetime_kb",
    "Lifetime (Sec)": "lifetime_seconds",
    "Active time": "active_time",
    "Lifetime threshold (KB)": "lifetime_threshold_kb",
    "Lifetime threshold (Sec)": "lifetime_threshold_seconds",
    "Total number of refreshes": "total_number_of_refreshes",
    "Expired SA instances": "expired_sa_instances",
    "Current SA instances": "current_sa_instances",
    "In SA DH group": "in_sa_dh_group",
    "In sa encrypt algorithm": "in_sa_encrypt_algorithm",
    "In SA AH auth algorithm": "in_sa_ah_auth_algorithm",
    "In SA ESP auth algo": "in_sa_esp_auth_algorithm",
    "In SA uncompress algorithm": "in_sa_uncompress_algorithm",
    "Out SA DH group": "out_sa_dh_group",
    "Out SA encryption algorithm": "out_sa_encryption_algorithm",
    "Out SA auth algorithm": "out_sa_auth_algorithm",
    "Out SA ESP auth algorithm": "out_sa_esp_auth_algorithm",
    "Out SA uncompress algorithm": "out_sa_uncompress_algorithm",
    "In octets": "in_octets",
    "Decompressed octets": "decompressed_octets",
    "In packets": "in_packets",
    "In drops": "in_drops",
    "In replay drops": "in_replay_drops",
    "In authentications": "in_authentications",
    "In authentication failures": "in_authentication_failures",
    "In decrypts": "in_decrypts",
    "In decrypt failures": "in_decrypt_failures",
    "Out octets": "out_octets",
    "Out uncompressed octets": "out_uncompressed_octets",
    "Out packets": "out_packets",
    "Out drops": "out_drops",
    "Out authentications": "out_authentications",
    "Out authentication failures": "out_authentication_failures",
    "Out encryptions": "out_encryptions",
    "Out encryption failures": "out_encryption_failures",
    "Compressed octets": "compressed_octets",
}

# The same two octet labels occur in the directional and trailing statistics.
_REPEATED = {"decompressed_octets", "out_uncompressed_octets"}
_TEXT = {
    "local_address",
    "remote_address",
    "ipsec_keying",
    "active_time",
    "in_sa_dh_group",
    "in_sa_encrypt_algorithm",
    "in_sa_ah_auth_algorithm",
    "in_sa_esp_auth_algorithm",
    "in_sa_uncompress_algorithm",
    "out_sa_dh_group",
    "out_sa_encryption_algorithm",
    "out_sa_auth_algorithm",
    "out_sa_esp_auth_algorithm",
    "out_sa_uncompress_algorithm",
}


def _tunnel(rows: list[str]) -> Tunnel:
    values: dict[str, object] = {}
    repeated: dict[str, list[int]] = {}
    for row in rows:
        label, sep, raw = row.partition(":")
        field = _FIELDS.get(label)
        value = raw.strip()
        if not sep or not field or not value:
            raise ValueError(f"Invalid tunnel field: {row}")
        if not has_value(value):
            continue
        if field in _TEXT:
            add(values, field, value, row)
        elif not value.isdecimal():
            raise ValueError(f"Invalid tunnel counter: {row}")
        elif field in _REPEATED:
            repeated.setdefault(field, []).append(int(value))
        else:
            add(values, field, int(value), row)
    values.update(repeated)
    return cast(Tunnel, values)


@register(OS.CISCO_IOSXE, "show crypto mib ipsec flowmib tunnel")
class ShowCryptoMibIpsecFlowmibTunnelParser(
    BaseParser[
        ShowCryptoMibIpsecFlowmibTunnelResult,
        "ShowCryptoMibIpsecFlowmibTunnelResultWithNulls",
    ]
):
    """Read show crypto mib ipsec flowmib tunnel output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoMibIpsecFlowmibTunnelResult:
        """Parse the CLI output."""
        vrfs: dict[str, dict[str, Tunnel]] = {}
        for header, body in blocks(cli_lines(output), r"vrf\s+(\S+)"):
            entries: dict[str, Tunnel] = {}
            for index, rows in blocks(body, r"Index:\s+(\d+)"):
                if not rows:
                    raise ValueError(f"Missing tunnel fields: {index[0]}")
                add(entries, index[1], _tunnel(rows), index[0])
            add(vrfs, header[1], entries, header[0])
        if not any(vrfs.values()):
            raise ValueError("Missing IPsec tunnels")
        return ShowCryptoMibIpsecFlowmibTunnelResult(vrfs=vrfs)
