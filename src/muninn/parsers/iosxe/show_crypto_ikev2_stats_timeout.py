"""Parse IOS-XE 'show crypto ikev2 stats timeout' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, command_body
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_stats_timeout import (
        ShowCryptoIkev2StatsTimeoutResultWithNulls,
    )


TimerName = Annotated[str, SchemaDoc("IKEv2 timer name.")]


class ShowCryptoIkev2StatsTimeoutResult(TypedDict):
    """Timeout count by timer name."""

    timed_out: dict[TimerName, int]


@register(OS.CISCO_IOSXE, "show crypto ikev2 stats timeout")
class ShowCryptoIkev2StatsTimeoutParser(
    BaseParser[
        ShowCryptoIkev2StatsTimeoutResult, "ShowCryptoIkev2StatsTimeoutResultWithNulls"
    ]
):
    """Parse IKEv2 timer statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2StatsTimeoutResult:
        """Keep multiword timer names intact."""
        lines = Lines(command_body(output, cls.command))
        lines.expect(SEPARATOR_DASH)
        lines.expect(r"IKEV2 TIMER\s+TIMED OUT")
        lines.expect(SEPARATOR_DASH)
        counts: dict[str, int] = {}
        seen: set[str] = set()
        while lines.rows:
            row = lines.expect(rf"(.+?\s+TIMER)(?:\s*({NUMBER}))?")
            if row[1] in seen:
                raise ValueError(f"Duplicate IKEv2 timer: {row[0]}")
            seen.add(row[1])
            if row[2] and row[2].isdecimal():
                counts[row[1]] = int(row[2])
        if not counts:
            raise ValueError("Missing IKEv2 timer counts")
        return ShowCryptoIkev2StatsTimeoutResult(timed_out=counts)
