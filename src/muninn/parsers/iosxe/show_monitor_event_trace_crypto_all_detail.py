"""IOS-XE crypto event traces grouped by buffer."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_event_trace import CryptoTrace, read_trace
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor_event_trace_crypto_all_detail import (
        ShowMonitorEventTraceCryptoAllDetailResultWithNulls,
    )

TraceName = Annotated[str, SchemaDoc("Crypto trace buffer name, such as pki_event.")]


class ShowMonitorEventTraceCryptoAllDetailResult(TypedDict):
    """Trace buffers and the interrupt context allocation counter."""

    traces: dict[TraceName, CryptoTrace]
    interrupt_context_allocation_count: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show monitor event-trace crypto from-boot (?P<lines>\d+)",
    doc_template="show monitor event-trace crypto from-boot <lines>",
)
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto from-boot")
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto latest detail")
@register(OS.CISCO_IOSXE, "show monitor event-trace crypto all detail")
class ShowMonitorEventTraceCryptoAllDetailParser(
    BaseParser[
        ShowMonitorEventTraceCryptoAllDetailResult,
        "ShowMonitorEventTraceCryptoAllDetailResultWithNulls",
    ]
):
    """Parse the headed buffers printed together by crypto trace commands."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMonitorEventTraceCryptoAllDetailResult:
        """Preserve even the named buffers with no events."""
        lines = Lines(output, r"show monitor event-trace crypto [^|]+")
        result = ShowMonitorEventTraceCryptoAllDetailResult(traces={})
        while header := lines.take(r"(\w+_\w+):"):
            trace = read_trace(lines)
            if not trace:
                trace["events"] = []
            add(result["traces"], header[1], trace, header[0])
        count = lines.number(r"interrupt context allocation count\s*=\s*(.+)")
        lines.finish()
        if not result["traces"]:
            raise ValueError("Missing crypto trace buffers")
        if count is not None:
            result["interrupt_context_allocation_count"] = count
        return result
