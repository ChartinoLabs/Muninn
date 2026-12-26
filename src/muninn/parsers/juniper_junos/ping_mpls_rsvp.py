"""Parser for Junos 'ping mpls rsvp' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._mpls_fields import junos_lines, store_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.ping_mpls_rsvp import PingMplsRsvpResultWithNulls


class PingMplsRsvpResult(TypedDict):
    """Probe responses and reported LSP ping statistics."""

    responses: str
    packets_transmitted: NotRequired[int]
    packets_received: NotRequired[int]
    packet_loss_percent: NotRequired[float]


_STATS = re.compile(
    r"(?P<packets_transmitted>\S+) packets transmitted,\s+"
    r"(?P<packets_received>\S+) packets received,\s+"
    r"(?P<packet_loss_percent>\S+)% packet loss"
)


@register(
    OS.JUNIPER_JUNOS,
    r"ping mpls rsvp (?P<lsp_name>[^\s|]+)",
    doc_template="ping mpls rsvp <lsp-name>",
)
class PingMplsRsvpParser(BaseParser[PingMplsRsvpResult, "PingMplsRsvpResultWithNulls"]):
    """Parse Junos 'ping mpls rsvp' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> PingMplsRsvpResult:
        """Keep the ordered response symbols and the printed loss percentage."""
        lines = junos_lines(output, r"ping mpls rsvp \S+")
        if len(lines) != 3 or lines[1] != "--- lsping statistics ---":
            raise ValueError(f"Invalid LSP ping output: {lines}")
        if not re.fullmatch(r"\S+", lines[0]) or not (
            stats := _STATS.fullmatch(lines[2])
        ):
            raise ValueError(f"Invalid LSP ping results: {lines}")
        result: dict[str, object] = {"responses": lines[0]}
        store_fields(result, stats, PingMplsRsvpResult)
        return cast(PingMplsRsvpResult, result)
