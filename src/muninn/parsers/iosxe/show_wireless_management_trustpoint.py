"""Parse 'show wireless management trustpoint' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import system_lines
from ._wireless_counters import wireless_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_management_trustpoint import (
        ShowWirelessManagementTrustpointResultWithNulls,
    )


class ShowWirelessManagementTrustpointResult(TypedDict):
    """Wireless management certificate and private key status."""

    trustpoint_name: NotRequired[str]
    certificate_info: NotRequired[str]
    certificate_type: NotRequired[str]
    certificate_hash: NotRequired[str]
    private_key_info: NotRequired[str]
    fips_suitability: NotRequired[str]


_FIELDS = {
    "Trustpoint Name": "trustpoint_name",
    "Certificate Info": "certificate_info",
    "Certificate Type": "certificate_type",
    "Certificate Hash": "certificate_hash",
    "Private key Info": "private_key_info",
    "FIPS suitability": "fips_suitability",
}


@register(OS.CISCO_IOSXE, "show wireless management trustpoint")
class ShowWirelessManagementTrustpointParser(
    BaseParser[
        ShowWirelessManagementTrustpointResult,
        "ShowWirelessManagementTrustpointResultWithNulls",
    ]
):
    """Read the management trustpoint even when its name is blank."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowWirelessManagementTrustpointResult:
        """Keep explicit availability and suitability states."""
        fields = wireless_fields(system_lines(output, cls.command), _FIELDS, set())
        if not fields:
            raise ValueError("Missing management trustpoint information")
        return cast(ShowWirelessManagementTrustpointResult, fields)
