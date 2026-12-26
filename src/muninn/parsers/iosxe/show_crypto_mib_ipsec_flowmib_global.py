"""Parse IOS-XE `show crypto mib ipsec flowmib global` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, counter_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_mib_ipsec_flowmib_global import (
        ShowCryptoMibIpsecFlowmibGlobalResultWithNulls,
    )


class GlobalCounters(TypedDict):
    """IPsec counters for one reported VRF."""

    active_tunnels: NotRequired[int]
    previous_tunnels: NotRequired[int]
    in_octets: NotRequired[int]
    out_octets: NotRequired[int]
    in_packets: NotRequired[int]
    out_packets: NotRequired[int]
    uncompressed_encrypted_bytes: NotRequired[int]
    in_packets_drops: NotRequired[int]
    out_packets_drops: NotRequired[int]
    in_replay_drops: NotRequired[int]
    in_authentications: NotRequired[int]
    out_authentications: NotRequired[int]
    in_decrypts: NotRequired[int]
    out_encrypts: NotRequired[int]
    compressed_bytes: NotRequired[int]
    uncompressed_bytes: NotRequired[int]
    in_uncompressed_bytes: NotRequired[int]
    out_uncompressed_bytes: NotRequired[int]
    in_decrypt_failures: NotRequired[int]
    out_encrypt_failures: NotRequired[int]
    no_sa_failures: NotRequired[int]
    protocol_use_failures: NotRequired[int]
    system_capacity_failures: NotRequired[int]
    in_authentication_failures: NotRequired[int]
    out_authentication_failures: NotRequired[int]


VrfLabel = Annotated[
    str, SchemaDoc("Printed VRF label, including ??? for unnamed VRFs.")
]


class ShowCryptoMibIpsecFlowmibGlobalResult(TypedDict):
    """Named VRFs and counters whose VRF names are unavailable."""

    vrfs: dict[VrfLabel, list[GlobalCounters]]


_COUNTERS = {
    "Active Tunnels": "active_tunnels",
    "Previous Tunnels": "previous_tunnels",
    "In octets": "in_octets",
    "Out octets": "out_octets",
    "In packets": "in_packets",
    "Out packets": "out_packets",
    "Uncompressed encrypted bytes": "uncompressed_encrypted_bytes",
    "In packets drops": "in_packets_drops",
    "Out packets drops": "out_packets_drops",
    "In replay drops": "in_replay_drops",
    "In authentications": "in_authentications",
    "Out authentications": "out_authentications",
    "In decrypts": "in_decrypts",
    "Out encrypts": "out_encrypts",
    "Compressed bytes": "compressed_bytes",
    "Uncompressed bytes": "uncompressed_bytes",
    "In uncompressed bytes": "in_uncompressed_bytes",
    "Out uncompressed bytes": "out_uncompressed_bytes",
    "In decrypt failures": "in_decrypt_failures",
    "Out encrypt failures": "out_encrypt_failures",
    "No SA failures": "no_sa_failures",
    "Protocol use failures": "protocol_use_failures",
    "System capacity failures": "system_capacity_failures",
    "In authentication failures": "in_authentication_failures",
    "Out authentication failures": "out_authentication_failures",
}


@register(OS.CISCO_IOSXE, "show crypto mib ipsec flowmib global")
class ShowCryptoMibIpsecFlowmibGlobalParser(
    BaseParser[
        ShowCryptoMibIpsecFlowmibGlobalResult,
        "ShowCryptoMibIpsecFlowmibGlobalResultWithNulls",
    ]
):
    """Read show crypto mib ipsec flowmib global output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoMibIpsecFlowmibGlobalResult:
        """Parse the CLI output."""
        result = ShowCryptoMibIpsecFlowmibGlobalResult(vrfs={})
        for header, rows in blocks(cli_lines(output), r"vrf\s+(\S+)"):
            counters = cast(GlobalCounters, counter_fields(rows, _COUNTERS))
            if header[1] == "???":
                result["vrfs"].setdefault(header[1], []).append(counters)
            else:
                add(result["vrfs"], header[1], [counters], header[0])
        if not result["vrfs"]:
            raise ValueError("Missing IPsec flow MIB counters")
        return result
