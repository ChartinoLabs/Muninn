"""Parse IOS-XE show pppoe summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._bng import AlignedLines, columns
from ._cli import NUMBER
from ._fields import add
from ._l2vpn import match_columns

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pppoe_summary import ShowPppoeSummaryResultWithNulls


class SessionCounts(TypedDict):
    """Sessions by termination state."""

    total: NotRequired[int]
    pta: NotRequired[int]
    fwded: NotRequired[int]
    trans: NotRequired[int]


class ShowPppoeSummaryResult(TypedDict):
    """Client count or PPPoE interface summary."""

    client_sessions: NotRequired[int]
    total: NotRequired[SessionCounts]
    interfaces: NotRequired[dict[InterfaceName, SessionCounts]]


_COUNTS = (
    rf"\s+(?P<total>{NUMBER})\s+(?P<pta>{NUMBER})"
    rf"\s+(?P<fwded>{NUMBER})\s+(?P<trans>{NUMBER})"
)


def _counts(row: re.Match[str]) -> SessionCounts:
    return cast(SessionCounts, columns(row, numbers=tuple(row.groupdict())))


@register(OS.CISCO_IOSXE, "show pppoe summary")
class ShowPppoeSummaryParser(
    BaseParser[ShowPppoeSummaryResult, "ShowPppoeSummaryResultWithNulls"]
):
    """Parse show pppoe summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPppoeSummaryResult:
        """Read the reported entries."""
        lines = AlignedLines(output, "show pppoe summary")
        if count := lines.take(r"(\d+) client session"):
            lines.finish()
            return ShowPppoeSummaryResult(client_sessions=int(count[1]))
        lines.expect(r"PTA\s*:\s*Locally terminated sessions")
        lines.expect(r"FWDED:\s*Forwarded sessions")
        lines.expect(r"TRANS:\s*All other sessions \(in transient state\)")
        header = lines.rows[0] if lines.rows else ""
        lines.expect(r"TOTAL\s+PTA\s+FWDED\s+TRANS")
        # The four counters are right aligned under the ends of the labels.
        ends = [token.end() for token in re.finditer(r"\S+", header)]
        starts = [0, ends[0] - (ends[1] - ends[0]), *ends[:-1]]
        result = ShowPppoeSummaryResult(
            total=_counts(
                match_columns(
                    re.compile("TOTAL" + _COUNTS),
                    lines.expect(r"TOTAL\s+.+")[0],
                    starts,
                )
            )
        )
        while lines.rows:
            line = lines.rows.popleft().rstrip()
            positions = starts
            if INTERFACE_NAME_RE.fullmatch(line) and lines.rows:
                positions = [0, *(len(line) + pos for pos in starts[1:])]
                line += lines.rows.popleft().rstrip()
            row = match_columns(
                re.compile(rf"({INTERFACE_NAME})" + _COUNTS), line, positions
            )
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(result.setdefault("interfaces", {}), name, _counts(row), row[0])
        return result
