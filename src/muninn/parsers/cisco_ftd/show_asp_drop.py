"""Parser for 'show asp drop' command on Cisco ASA and FTD."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_asp_drop import (
        ShowAsaAspDropResultWithNulls,
        ShowAspDropResultWithNulls,
    )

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


class AsaDropEntry(TypedDict):
    """ASA can omit an unavailable count."""

    description: str
    count: NotRequired[int]


class AsaDropSection(TypedDict):
    """Drops in one ASA section."""

    drops: dict[DropReason, AsaDropEntry]
    last_clearing: NotRequired[str]


class ShowAsaAspDropResult(TypedDict, total=False):
    """ASA frame and flow drops."""

    frame_drops: AsaDropSection
    flow_drops: AsaDropSection


_DROP_ENTRY_PATTERN = re.compile(
    r"^\s+(?P<description>.+?)\s+\((?P<reason>[^)]+)\)\s+(?P<count>\d+)\s*$"
)
# Long descriptions can truncate the reason before its closing parenthesis.
_ASA_DROP = re.compile(rf"\s+(.+?)\s+\(([^)\s]+)\)?\s+({NUMBER})")
_LAST_CLEARING_PATTERN = re.compile(r"^Last clearing:\s+(.+)$")

_SECTION_HEADERS = {"Frame drop:": "frame_drops", "Flow drop:": "flow_drops"}


def _add_counter(section: dict, line: str, *, asa: bool) -> None:
    if m := _LAST_CLEARING_PATTERN.fullmatch(line.strip()):
        if asa and "last_clearing" in section:
            raise ValueError(f"Repeated clearing time: {line}")
        if not asa or not is_unset(m[1]):
            section["last_clearing"] = m[1]
        return
    m = (_ASA_DROP if asa else _DROP_ENTRY_PATTERN).fullmatch(line)
    if not m:
        if asa:
            raise ValueError(f"Invalid drop counter: {line}")
        return
    if asa and m[2] in section["drops"]:
        raise ValueError(f"Repeated drop counter: {line}")
    entry = section["drops"][m[2]] = {"description": m[1]}
    if not is_unset(m[3]):
        entry["count"] = int(m[3])


def _parse_lines(output: str, *, asa: bool) -> dict:
    sections: dict = {}
    current = None
    for line in cli_lines(output, aligned=True) if asa else output.splitlines():
        if key := _SECTION_HEADERS.get(line.strip()):
            if asa and key in sections:
                raise ValueError(f"Repeated section: {line}")
            current = sections.setdefault(key, {"drops": {}})
        elif current is not None:
            _add_counter(current, line, asa=asa)
        elif asa:
            raise ValueError(f"Missing drop section: {line}")
    if not sections or (asa and not any(s["drops"] for s in sections.values())):
        raise ValueError("No ASP drop entries found in output")
    return sections


@register(OS.CISCO_FTD, "show asp drop")
class ShowAspDropParser(BaseParser[ShowAspDropResult, "ShowAspDropResultWithNulls"]):
    """FTD frame and flow counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowAspDropResult:
        """Keep the original FTD treatment of unrecognized rows."""
        return cast(ShowAspDropResult, _parse_lines(output, asa=False))


@register(OS.CISCO_ASA, "show asp drop")
class ShowAsaAspDropParser(
    BaseParser[ShowAsaAspDropResult, "ShowAsaAspDropResultWithNulls"]
):
    """ASA frame and flow counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowAsaAspDropResult:
        """Validate the rows under each drop heading."""
        return cast(ShowAsaAspDropResult, _parse_lines(output, asa=True))
