"""Parse IOS-XE `show crypto ikev2 stats psh` output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_stats_psh import (
        ShowCryptoIkev2StatsPshResultWithNulls,
    )


class ShowCryptoIkev2StatsPshResult(TypedDict):
    """IKEv2 PSH counters."""

    requested: NotRequired[int]
    request_success: NotRequired[int]
    return_requested: NotRequired[int]
    return_success: NotRequired[int]


_COUNTERS = {
    "ikev2 psh requested": "requested",
    "ikev2 psh request success": "request_success",
    "ikev2 psh return requested": "return_requested",
    "ikev2 psh return success": "return_success",
}


@register(OS.CISCO_IOSXE, "show crypto ikev2 stats psh")
class ShowCryptoIkev2StatsPshParser(
    BaseParser[ShowCryptoIkev2StatsPshResult, "ShowCryptoIkev2StatsPshResultWithNulls"]
):
    """Read show crypto ikev2 stats psh output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2StatsPshResult:
        """Parse the CLI output."""
        lines = cli_lines(output)
        if not lines or not re.fullmatch(r"-+IKEV2 PSH STATS-+", lines[0]):
            raise ValueError(f"Missing IKEv2 PSH heading: {lines[:1]}")
        lines = lines[1:]
        return cast(ShowCryptoIkev2StatsPshResult, counter_fields(lines, _COUNTERS))
