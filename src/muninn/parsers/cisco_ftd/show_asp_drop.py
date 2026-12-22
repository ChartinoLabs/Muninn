"""Parser for 'show asp drop' command on Cisco FTD."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_asp_drop import ShowAspDropResultWithNulls

DropReason = Annotated[str, SchemaDoc("Reason for dropping packets.")]


class DropEntry(TypedDict):
    """Schema for a single ASP drop counter entry."""

    description: str
    count: int


class DropSection(TypedDict):
    """Schema for a drop section (frame or flow)."""

    drops: dict[DropReason, DropEntry]
    last_clearing: NotRequired[str]


class ShowAspDropResult(TypedDict):
    """Schema for 'show asp drop' parsed output."""

    frame_drops: NotRequired[DropSection]
    flow_drops: NotRequired[DropSection]


# Pattern matches lines like:
#   No valid adjacency (no-adjacency)                                       797415
#   Flow is denied by configured rule (acl-drop)                             31803
_DROP_ENTRY_PATTERN = re.compile(
    r"^\s+"
    r"(?P<description>.+?)\s+"
    r"\((?P<reason>[^)]+)\)\s+"
    r"(?P<count>\d+)\s*$"
)

_LAST_CLEARING_PATTERN = re.compile(r"^Last clearing:\s+(.+)$")

_SECTION_HEADERS = {"Frame drop:": "frame", "Flow drop:": "flow"}


@register(OS.CISCO_FTD, "show asp drop")
class ShowAspDropParser(BaseParser[ShowAspDropResult, "ShowAspDropResultWithNulls"]):
    """Parser for 'show asp drop' command on Cisco FTD.

    Parses ASP (Accelerated Security Path) drop counters showing
    frame-level and flow-level packet drops with reasons and counts.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def _parse_lines(cls, output: str) -> ShowAspDropResult:
        """Collect only the drop sections whose headings appeared."""
        sections: ShowAspDropResult = {}
        current_section: DropSection | None = None

        for line in output.splitlines():
            stripped = line.strip()

            # Detect section headers
            if stripped in _SECTION_HEADERS:
                if _SECTION_HEADERS[stripped] == "frame":
                    current_section = sections.setdefault(
                        "frame_drops", DropSection(drops={})
                    )
                else:
                    current_section = sections.setdefault(
                        "flow_drops", DropSection(drops={})
                    )
                continue

            # Match last clearing line
            clearing_match = _LAST_CLEARING_PATTERN.match(stripped)
            if clearing_match and current_section:
                current_section["last_clearing"] = clearing_match.group(1)
                continue

            # Match drop entry lines
            entry_match = _DROP_ENTRY_PATTERN.match(line)
            if entry_match and current_section:
                reason = entry_match.group("reason")
                current_section["drops"][reason] = DropEntry(
                    description=entry_match.group("description"),
                    count=int(entry_match.group("count")),
                )

        return sections

    @classmethod
    def parse(cls, output: str) -> ShowAspDropResult:
        """Parse 'show asp drop' output on Cisco FTD.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed drop counters organized by frame drops and flow drops.

        Raises:
            ValueError: If no drop sections found in output.
        """
        sections = cls._parse_lines(output)
        if not sections:
            msg = "No ASP drop entries found in output"
            raise ValueError(msg)

        return sections
