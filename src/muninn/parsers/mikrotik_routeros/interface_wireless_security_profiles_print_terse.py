"""Parse 'interface wireless security-profiles print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import named_rows, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_wireless_security_profiles_print_terse import (  # noqa: E501
        InterfaceWirelessSecurityProfilesPrintTerseResultWithNulls,
    )


ProfileName = Annotated[str, SchemaDoc("Wireless security profile name.")]


class SecurityProfile(TypedDict):
    """Authentication, encryption, and RADIUS settings for one wireless profile."""

    flags: NotRequired[list[str]]
    mode: str
    authentication_types: NotRequired[list[str]]
    unicast_ciphers: list[str]
    group_ciphers: list[str]
    wpa_pre_shared_key: NotRequired[str]
    wpa2_pre_shared_key: NotRequired[str]
    supplicant_identity: NotRequired[str]
    eap_methods: NotRequired[list[str]]
    tls_mode: str
    tls_certificate: str
    mschapv2_username: NotRequired[str]
    mschapv2_password: NotRequired[str]
    disable_pmkid: NotRequired[bool]
    static_algo_0: str
    static_key_0: NotRequired[str]
    static_algo_1: str
    static_key_1: NotRequired[str]
    static_algo_2: str
    static_key_2: NotRequired[str]
    static_algo_3: str
    static_key_3: NotRequired[str]
    static_transmit_key: str
    static_sta_private_algo: str
    static_sta_private_key: NotRequired[str]
    radius_mac_authentication: NotRequired[bool]
    radius_mac_accounting: NotRequired[bool]
    radius_eap_accounting: NotRequired[bool]
    interim_update: str
    radius_mac_format: str
    radius_mac_mode: str
    radius_called_format: str
    radius_mac_caching: str
    group_key_update: str
    management_protection: str
    management_protection_key: NotRequired[str]


class InterfaceWirelessSecurityProfilesPrintTerseResult(TypedDict):
    """Wireless security settings by profile name."""

    profiles: dict[ProfileName, SecurityProfile]


@register(
    OS.MIKROTIK_ROUTEROS,
    "interface wireless security-profiles print terse without-paging",
)
@register(OS.MIKROTIK_ROUTEROS, "interface wireless security-profiles print terse")
class InterfaceWirelessSecurityProfilesPrintTerseParser(
    BaseParser[
        InterfaceWirelessSecurityProfilesPrintTerseResult,
        "InterfaceWirelessSecurityProfilesPrintTerseResultWithNulls",
    ]
):
    """Read wireless security profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.WIRELESS}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceWirelessSecurityProfilesPrintTerseResult:
        """Parse 'interface wireless security-profiles print terse' output."""
        # "none" selects open security, no certificate, or no static encryption.
        return {
            "profiles": named_rows(
                print_rows(output),
                SecurityProfile,
                none_settings=(
                    "mode",
                    "tls_certificate",
                    "static_algo_0",
                    "static_algo_1",
                    "static_algo_2",
                    "static_algo_3",
                    "static_sta_private_algo",
                ),
            )
        }
