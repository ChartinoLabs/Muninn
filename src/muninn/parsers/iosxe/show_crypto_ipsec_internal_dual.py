"""IOS-XE IPsec dual stack statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import counter_fields, named_blocks
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ipsec_internal_dual import (
        ShowCryptoIpsecInternalDualResultWithNulls,
    )


class SuccessStatistics(TypedDict, total=False):
    """Successful traffic filter operations."""

    apply_traffic_filter_success: int
    remove_traffic_filter_success: int


class ErrorStatistics(TypedDict, total=False):
    """Dual stack configuration errors."""

    no_ipv6_enabled: int
    apply_traffic_filter_failed: int
    ipv4_ace_create_failed: int
    ipv4_acl_insert_failed: int
    ipv6_ace_create_failed: int
    ipv6_acl_insert_failed: int
    invalid_parameters: int
    acl_retrieval_failed: int


class ShowCryptoIpsecInternalDualResult(TypedDict, total=False):
    """IPsec dual stack counters by outcome."""

    success: SuccessStatistics
    error: ErrorStatistics


_SUCCESS = {
    "Apply traffic filter success": "apply_traffic_filter_success",
    "Remove traffic filter success": "remove_traffic_filter_success",
}
_ERROR = {
    "No IPv6 enabled": "no_ipv6_enabled",
    "Apply traffic filter failed": "apply_traffic_filter_failed",
    "IPv4 ace create failed": "ipv4_ace_create_failed",
    "IPv4 ACL insert failed": "ipv4_acl_insert_failed",
    "IPv6 ace create failed": "ipv6_ace_create_failed",
    "IPv6 ACL insert failed": "ipv6_acl_insert_failed",
    "Invalid parameters": "invalid_parameters",
    "ACL retrieval failed": "acl_retrieval_failed",
}


@register(OS.CISCO_IOSXE, "show crypto ipsec internal dual")
class ShowCryptoIpsecInternalDualParser(
    BaseParser[
        ShowCryptoIpsecInternalDualResult, "ShowCryptoIpsecInternalDualResultWithNulls"
    ]
):
    """Parse IPsec dual stack success and error counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIpsecInternalDualResult:
        """Keep each counter in the section that reports it."""
        lines = Lines(output, cls.command)
        lines.expect(r"=+ IPSEC Dual Stack Statistics =+")
        result = ShowCryptoIpsecInternalDualResult()
        for name, rows in named_blocks(
            lines.rows, re.compile(r"(SUCCESS|ERROR) Statistics")
        ).items():
            if name == "SUCCESS":
                result["success"] = cast(
                    SuccessStatistics, counter_fields(rows, _SUCCESS)
                )
            else:
                result["error"] = cast(ErrorStatistics, counter_fields(rows, _ERROR))
        return result
