"""Parse IOS-XR show subscriber session all summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, without_prompt
from muninn.parsers.cisco_iosxr._system_tables import columns, integers
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_subscriber_session_all_summary import (
        ShowSubscriberSessionAllSummaryResultWithNulls,
    )


SessionState = Annotated[str, SchemaDoc("Subscriber session state.")]
FamilyOrLac = Annotated[str, SchemaDoc("Address family or LAC category.")]


class SessionCounts(TypedDict, total=False):
    """Session counts for the three printed access types."""

    pppoe: int
    ipsub_dhcp: int
    ipsub_pkt: int


class ShowSubscriberSessionAllSummaryResult(TypedDict):
    """Session counts and printed totals across all nodes."""

    by_state: dict[SessionState, SessionCounts]
    state_total: SessionCounts
    by_address_family_lac: dict[FamilyOrLac, SessionCounts]
    address_family_lac_total: SessionCounts


def _counts(
    lines: Lines, starts: list[int]
) -> tuple[dict[str, SessionCounts], SessionCounts]:
    entries: dict[str, SessionCounts] = {}
    while lines.line:
        line = " " * lines.indent + lines.require(".+")[0]
        cells = re.split(r"\s{2,}", line.strip())
        name, pppoe, dhcp, pkt = cells if len(cells) == 4 else columns(line, *starts)
        if not name or not (pppoe or dhcp or pkt) or "  " in name:
            raise ValueError(line)
        counts = cast(
            SessionCounts, integers(line, pppoe=pppoe, ipsub_dhcp=dhcp, ipsub_pkt=pkt)
        )
        if name == "Total:":
            if not entries:
                raise ValueError(line)
            return entries, counts
        check_new(entries, name, line)
        entries[name] = counts
    raise ValueError("Missing subscriber total")


@register(OS.CISCO_IOSXR, "show subscriber session all summary")
class ShowSubscriberSessionAllSummaryParser(
    BaseParser[
        ShowSubscriberSessionAllSummaryResult,
        "ShowSubscriberSessionAllSummaryResultWithNulls",
    ]
):
    """Parse show subscriber session all summary on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowSubscriberSessionAllSummaryResult:
        """Return subscriber session all summary data from the CLI output."""
        lines = Lines(without_prompt(output))
        lines.require("Session Summary Information for all nodes")
        heading = " " * lines.indent + lines.require(r"Type\s+PPPoE\s+IPSub\s+IPSub")[0]
        starts = [m.start() for m in re.finditer("PPPoE|IPSub", heading)]
        lines.require(r"\(DHCP\)\s+\(PKT\)")
        lines.require(r"[= ]+")
        lines.require("Session Counts by State:")
        states, state_total = _counts(lines, starts)
        lines.require("Session Counts by Address-Family/LAC:")
        families, family_total = _counts(lines, starts)
        if lines.line:
            raise ValueError(lines.line)
        return ShowSubscriberSessionAllSummaryResult(
            by_state=states,
            state_total=state_total,
            by_address_family_lac=families,
            address_family_lac_total=family_total,
        )
