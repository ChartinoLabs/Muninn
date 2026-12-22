"""Parse IOS-XR show mpls ldp nsr summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_nsr_summary import SummaryWithNulls

SessionState = Annotated[str, SchemaDoc("LDP session state.")]


class Summary(TypedDict, total=False):
    """Session counts."""

    total: int
    nsr_eligible: int
    synced: int
    states: dict[SessionState, int]


@register(OS.CISCO_IOSXR, "show mpls ldp nsr summary")
class ShowMplsLdpNsrSummaryParser(BaseParser[Summary, "SummaryWithNulls"]):
    """Parse mpls ldp nsr summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Summary:
        """Return structured mpls ldp nsr summary data."""
        result = Summary()
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Total:"):
                m = re.fullmatch(
                    r"Total: (\d+), NSR-eligible: (\d+), Sync-ed: (\d+)", line
                )
                if not m:
                    raise ValueError("Invalid NSR counts")
                result.update(total=int(m[1]), nsr_eligible=int(m[2]), synced=int(m[3]))
            elif m := re.fullmatch(r"\((\d+) ([^)]+)\)", line):
                result.setdefault("states", {})[m[2]] = int(m[1])
        if not result:
            raise ValueError("Missing NSR counts")
        return result
