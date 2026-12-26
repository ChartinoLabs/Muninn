"""Parse IOS-XE `show crypto ikev2 stats reconnect` output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_stats_reconnect import (
        ShowCryptoIkev2StatsReconnectResultWithNulls,
    )


class ShowCryptoIkev2StatsReconnectResult(TypedDict):
    """IKEv2 reconnect counters."""

    total_incoming_reconnect_connection: NotRequired[int]
    success_reconnect_connection: NotRequired[int]
    failed_reconnect_connection: NotRequired[int]
    reconnect_capable_active_sessions: NotRequired[int]
    reconnect_capable_inactive_sessions: NotRequired[int]


_COUNTERS = {
    "Total incoming reconnect connection": "total_incoming_reconnect_connection",
    "Success reconnect connection": "success_reconnect_connection",
    "Failed reconnect connection": "failed_reconnect_connection",
    "Reconnect capable active session count": "reconnect_capable_active_sessions",
    "Reconnect capable inactive session count": "reconnect_capable_inactive_sessions",
}


@register(OS.CISCO_IOSXE, "show crypto ikev2 stats reconnect")
class ShowCryptoIkev2StatsReconnectParser(
    BaseParser[
        ShowCryptoIkev2StatsReconnectResult,
        "ShowCryptoIkev2StatsReconnectResultWithNulls",
    ]
):
    """Read show crypto ikev2 stats reconnect output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2StatsReconnectResult:
        """Parse the CLI output."""
        lines = cli_lines(output)
        return cast(
            ShowCryptoIkev2StatsReconnectResult, counter_fields(lines, _COUNTERS)
        )
