"""Parse 'show nve ethernet-segment summary' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import insert, interface, reported, table_rows
from ._nve import ESI, Esi

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nve_ethernet_segment_summary import (
        ShowNveEthernetSegmentSummaryResultWithNulls,
    )


class SegmentSummary(TypedDict):
    """Parent and state of an Ethernet segment."""

    parent_interface: NotRequired[str]
    es_state: NotRequired[str]


class ShowNveEthernetSegmentSummaryResult(TypedDict):
    """Ethernet segment summaries by ESI."""

    ethernet_segments: dict[Esi, SegmentSummary]


@register(
    OS.CISCO_NXOS,
    rf"show nve ethernet-segment summary esi (?P<esi>{ESI})",
    doc_template="show nve ethernet-segment summary esi <esi>",
)
@register(OS.CISCO_NXOS, "show nve ethernet-segment summary")
class ShowNveEthernetSegmentSummaryParser(
    BaseParser[
        ShowNveEthernetSegmentSummaryResult,
        "ShowNveEthernetSegmentSummaryResultWithNulls",
    ]
):
    """Parse 'show nve ethernet-segment summary' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowNveEthernetSegmentSummaryResult:
        """Read the summary table, including filtered output."""
        segments: dict[str, SegmentSummary] = {}
        for line in table_rows(
            output, "ESI Parent interface ES State", ("Parent interface", "ES State")
        ):
            match = re.fullmatch(rf"\s*({ESI})\s+(\S+)(?:\s+(.+))?", line)
            if not match:
                raise ValueError(f"Invalid Ethernet segment: {line}")
            esi, parent, state = match.groups()
            entry = SegmentSummary()
            if reported(parent):
                entry["parent_interface"] = interface(parent)
            if state and reported(state):
                entry["es_state"] = state
            insert(segments, esi, entry, line)
        if not segments:
            raise ValueError("No Ethernet segments")
        return ShowNveEthernetSegmentSummaryResult(ethernet_segments=segments)
