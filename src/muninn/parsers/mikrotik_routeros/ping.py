"""Parse 'ping' on MikroTik RouterOS."""

import re
from collections import deque
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

from ._print_rows import add, entry, lines, pairs

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ping import PingResultWithNulls


class Response(TypedDict):
    """One response or timeout."""

    host: str
    size: NotRequired[int]
    ttl: NotRequired[int]
    time: NotRequired[str]
    status: NotRequired[str]


class Summary(TypedDict):
    """Packet totals, loss, and any reported round-trip times."""

    sent: NotRequired[int]
    received: NotRequired[int]
    packet_loss: NotRequired[str]
    min_rtt: NotRequired[str]
    avg_rtt: NotRequired[str]
    max_rtt: NotRequired[str]


class PingResult(TypedDict):
    """Ping responses by sequence and the printed summary."""

    responses: dict[SequenceNumber, Response]
    summary: Summary


_RESPONSE = re.compile(r"\s*(?P<seq>\d+)\s+(?P<host>\S+)(?:\s+(?P<size>\S+))?\s*")


def _response(line: str, ttl: int, time: int, status: int) -> tuple[str, Response]:
    """MAC replies omit TTL. Timeouts leave size, TTL, and time blank."""
    match = _RESPONSE.fullmatch(line[:ttl])
    if not match or not line[time:].strip():
        raise ValueError(f"Invalid ping response: {line}")
    fields = match.groupdict("")
    seq = fields.pop("seq")
    fields["ttl"] = line[ttl:time].strip()
    if line[time:status].strip():
        fields["time"], _, fields["status"] = line[time:].strip().partition(" ")
        fields["status"] = fields["status"].strip()
    else:
        fields["status"] = line[status:].strip()
    return seq, entry(Response, fields, line)


@register(OS.MIKROTIK_ROUTEROS, "ping without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ping")
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Read ping responses by sequence and the printed summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Parse 'ping' output."""
        rows = deque(lines(output))
        header = rows.popleft() if rows else ""
        if header.split() != ["SEQ", "HOST", "SIZE", "TTL", "TIME", "STATUS"]:
            raise ValueError(f"Invalid ping heading: {header}")
        ttl, time, status = (
            header.index("TTL"),
            header.index("TIME"),
            header.index("STATUS"),
        )
        responses: dict[str, Response] = {}
        while rows and not rows[0].lstrip().startswith("sent="):
            line = rows.popleft()
            seq, response = _response(line, ttl, time, status)
            add(responses, seq, response, line)
        if not responses or len(rows) != 1:
            raise ValueError(f"Expected ping responses and summary: {output}")
        summary = rows.pop()
        fields = pairs(summary.strip())
        if not {"sent", "received", "packet-loss"} <= fields.keys():
            raise ValueError(f"Incomplete ping summary: {summary}")
        return {
            "responses": responses,
            "summary": entry(Summary, fields, summary),
        }
