"""Parse 'ping <address>' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import cells, interface, lines, match
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.ping import PingResultWithNulls


class PingResult(TypedDict):
    """Probe parameters and reported delivery counts."""

    destination: NotRequired[str]
    interface: NotRequired[str]
    count: NotRequired[int]
    size: NotRequired[int]
    send_count: NotRequired[int]
    receive_count: NotRequired[int]
    from_address: NotRequired[str]
    packet_size: NotRequired[int]


@register(
    OS.CISCO_AIREOS,
    r"ping (?P<address>[^\s|]+) (?P<interface>[^\s|]+) (?P<count>\d+) (?P<size>\d+)",
    doc_template="ping <address> <interface> <count> <size>",
)
@register(
    OS.CISCO_AIREOS,
    r"ping (?P<address>[^\s|]+) (?P<interface>[^\s|]+) (?P<count>\d+)",
    doc_template="ping <address> <interface> <count>",
)
@register(OS.CISCO_AIREOS, r"ping (?P<address>[^\s|]+)", doc_template="ping <address>")
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Parse 'ping <address>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Read the optional command echo and reply counters."""
        rows = lines(output)
        params: dict = {}
        if rows[0].lower().startswith("ping "):
            echo = match(
                r"(?i)ping\s+(\S+)(?:\s+(\S+)\s+(\d+)(?:\s+(\d+))?)?", rows.pop(0)
            )
            params = cells(
                echo[0],
                (
                    "destination",
                    ("interface", interface),
                    ("count", int),
                    ("size", int),
                ),
                echo.groups(),
            )
        if len(rows) != 1:
            raise ValueError(f"Expected one ping reply: {rows}")
        reply = match(
            r"Send count=([^,\s]+),\s*Receive count=(\S+) from ([^,\s]+)"
            r"(?:,\s*Packet size\s*=\s*(\S+))?",
            rows[0],
        )
        params.update(
            cells(
                rows[0],
                (
                    ("send_count", int),
                    ("receive_count", int),
                    "from_address",
                    ("packet_size", int),
                ),
                reply.groups(),
            )
        )
        return cast(PingResult, params)
