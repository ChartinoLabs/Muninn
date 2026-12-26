"""IOS-XE single and merged crypto event traces."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_event_trace import CryptoTrace, read_trace
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor_event_trace_crypto import CryptoTraceWithNulls


@register(
    OS.CISCO_IOSXE,
    r"show monitor event-trace crypto merged (?P<mode>[^\s|]+)"
    r" (?P<lines>\d+) (?P<detail>detail)",
    doc_template="show monitor event-trace crypto merged <mode> <lines> <detail>",
)
@register(
    OS.CISCO_IOSXE,
    r"show monitor event-trace crypto merged (?P<mode>[^\s|]+) (?P<detail>detail)",
    doc_template="show monitor event-trace crypto merged <mode> <detail>",
)
@register(
    OS.CISCO_IOSXE,
    r"show monitor event-trace crypto ipsec event back (?P<line_range>\d+:\d+)",
    doc_template="show monitor event-trace crypto ipsec event back <line-range>",
)
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto ipsec event latest")
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto ipsec event all")
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto ikev2 event all")
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto pki event all")
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto pki error all")
class ShowMonitorEventTraceCryptoParser(
    BaseParser[CryptoTrace, "CryptoTraceWithNulls"]
):
    """Parse crypto logs with an optional trace name on each event."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> CryptoTrace:
        """Preserve simultaneous events and the order of merged traces."""
        lines = Lines(output, r"show monitor event-trace crypto [^|]+")
        trace = read_trace(lines)
        lines.finish()
        if not trace:
            raise ValueError("Missing crypto trace")
        return trace
