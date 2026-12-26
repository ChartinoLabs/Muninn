"""Parse IOS-XE show lisp platform smr known-locators output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._lisp_multihoming import address
from ._lisp_tables import Locator

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_platform_smr_known_locators import (
        ShowLispPlatformSmrKnownLocatorsResultWithNulls,
    )

SourceType = Annotated[str, SchemaDoc("Locator source type, such as MS.")]


class KnownLocator(TypedDict, total=False):
    """Sources of a routing locator, grouped by source type."""

    known_from: dict[SourceType, list[str]]


class ShowLispPlatformSmrKnownLocatorsResult(TypedDict):
    """Requested SMR masks and known routing locators by VRF."""

    masked_smr_bits: NotRequired[dict[AddressFamily, int]]
    vrfs: dict[VrfName, dict[Locator, KnownLocator]]


def _masks(lines: Lines) -> dict[str, int]:
    masks: dict[str, int] = {}
    seen: set[str] = set()
    while mask := lines.take(rf"(\S+):\s+(?:(\d+) bits|{PLACEHOLDER}(?: bits)?)"):
        if mask[1] in seen:
            raise ValueError(f"Duplicate SMR mask: {mask[0]}")
        seen.add(mask[1])
        if mask[2]:
            masks[mask[1]] = int(mask[2])
    if not seen:
        raise ValueError(f"Missing SMR mask: {lines.next_line}")
    return masks


def _sources(lines: Lines, value: str | None, line: str) -> KnownLocator:
    if not value or is_placeholder(value):
        return KnownLocator()
    while value.endswith(","):
        value += " " + lines.expect(rf"\S+\s+{IP_ADDRESS}.*")[0]
    entry = KnownLocator(known_from={})
    for item in re.split(r",\s*", value):
        row = re.fullmatch(rf"(\S+)\s+({IP_ADDRESS})", item)
        if not row:
            raise ValueError(f"Invalid locator source {item!r}: {line}")
        sources = entry["known_from"].setdefault(row[1], [])
        if row[2] in sources:
            raise ValueError(f"Duplicate locator source: {line}")
        sources.append(address(row[2], line))
    return entry


@register(OS.CISCO_IOSXE, "show lisp platform smr known-locators")
class ShowLispPlatformSmrKnownLocatorsParser(
    BaseParser[
        ShowLispPlatformSmrKnownLocatorsResult,
        "ShowLispPlatformSmrKnownLocatorsResultWithNulls",
    ]
):
    """Parse show lisp platform smr known-locators."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPlatformSmrKnownLocatorsResult:
        """Read masks and all sources for each known locator."""
        lines = Lines(output, r"sh(?:ow)? lisp platform smr known-locators")
        lines.expect("Platform requested masked SMR for:")
        result = ShowLispPlatformSmrKnownLocatorsResult(vrfs={})
        if masks := _masks(lines):
            result["masked_smr_bits"] = masks
        while lines.next_line:
            header = lines.expect(r"LISP known locators in VRF (\S+)")
            lines.expect(r"RLOC\s+Known from")
            locators: dict[str, KnownLocator] = {}
            while row := lines.take(rf"({IP_ADDRESS})(?:\s+(.+))?"):
                locator = address(row[1], row[0])
                add(locators, locator, _sources(lines, row[2], row[0]), row[0])
            if not locators:
                raise ValueError(f"Missing known locators: {lines.next_line}")
            add(result["vrfs"], header[1], locators, header[0])
        if not result["vrfs"]:
            raise ValueError("Missing VRF table")
        return result
