"""Parse IOS-XE QFP SIP ALG statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._qfp_alg import Counter
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics_sip import (  # noqa: E501
        QfpAlgStatisticsSipResultWithNulls,
    )


Method = Annotated[str, SchemaDoc("SIP request method.")]


class Request(TypedDict, total=False):
    """Request count, corresponding 200-OK responses, and retransmissions."""

    received: int
    ok_200: int
    rexmit_invite: int


class Receive(TypedDict):
    """SIP requests and other receive counters."""

    requests: NotRequired[dict[Method, Request]]
    counters: NotRequired[dict[Counter, int]]


class QfpAlgStatisticsSipResult(TypedDict, total=False):
    """SIP information pool usage and statistics by section."""

    info_pool_used_chunk_entries: int
    receive: Receive
    events: dict[Counter, int]
    errors: dict[Counter, int]
    writeback_errors: dict[Counter, int]
    dos_errors: dict[Counter, int]
    counters_cleared: bool


_REQUEST = (
    rf"(\S+):\s*({NUMBER})\s+->\s+200-OK:\s*({NUMBER})"
    rf"(?:\s+Rexmit-invite\s+({NUMBER}))?"
)
# Sess Malloc Failed is printed without a colon.
_COUNTER = re.compile(rf"(?:([^:>]+?):|(Sess Malloc Failed))\s+({NUMBER})(?:\s+|$)")


def _counts(lines: Lines) -> dict[str, int]:
    counts: dict[str, int] = {}
    seen: set[str] = set()
    while ":" in lines.next_line:
        line = lines.rows.popleft()
        pos = 0
        while pos < len(line):
            field = _COUNTER.match(line, pos)
            if not field:
                raise ValueError(f"Invalid SIP counters: {line}")
            label = field[1] or field[2]
            if label in seen:
                raise ValueError(f"Duplicate SIP counter: {line}")
            seen.add(label)
            if field[3].isdecimal():
                counts[label] = int(field[3])
            pos = field.end()
    return counts


def _receive(lines: Lines) -> Receive:
    receive = Receive()
    while row := lines.take(_REQUEST):
        entry = Request(
            **counters(received=row[2], ok_200=row[3], rexmit_invite=row[4] or "")
        )
        add(receive.setdefault("requests", {}), row[1], entry, row[0])
    if counts := _counts(lines):
        receive["counters"] = counts
    return receive


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature alg statistics sip l7data",
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics sip clear"
)
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature alg statistics sip"
)
class QfpAlgStatisticsSipParser(
    BaseParser[QfpAlgStatisticsSipResult, "QfpAlgStatisticsSipResultWithNulls"]
):
    """Parse SIP ALG statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgStatisticsSipResult:
        """Read SIP ALG statistics from CLI output."""
        lines = Lines(
            output,
            "show platform hardware qfp active feature "
            r"alg statistics sip(?: clear| l7data)?",
        )
        result = QfpAlgStatisticsSipResult()
        if (
            used := lines.number(r"SIP info pool used chunk entries number:\s*(.+)")
        ) is not None:
            result["info_pool_used_chunk_entries"] = used
        if lines.take("RECEIVE"):
            result["receive"] = _receive(lines)
        if lines.take("Events"):
            result["events"] = _counts(lines)
        if lines.take("Errors"):
            result["errors"] = _counts(lines)
        if lines.take("Writeback Errors"):
            result["writeback_errors"] = _counts(lines)
        if lines.take("DoS Errors"):
            result["dos_errors"] = _counts(lines)
        if lines.take(r"SIP ALG counters cleared after display\."):
            result["counters_cleared"] = True
        lines.finish()
        if "info_pool_used_chunk_entries" not in result and not any(result.values()):
            raise ValueError("Missing SIP statistics")
        return result
