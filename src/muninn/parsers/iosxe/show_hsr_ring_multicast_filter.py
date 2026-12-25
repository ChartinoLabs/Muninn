"""Parse IOS-XE show hsr ring multicast-filter."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._hsr_ring import RingName, rings
from ._security import has_value, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hsr_ring_multicast_filter import (
        ShowHsrRingMulticastFilterResultWithNulls,
    )

FilterNumber = Annotated[str, SchemaDoc("Multicast filter number.")]


class MulticastFilter(TypedDict):
    """Destination MAC address and mask."""

    address: NotRequired[str]
    mask: NotRequired[str]


class RingFilters(TypedDict):
    """Numbered multicast filters."""

    filters: dict[FilterNumber, MulticastFilter]


class ShowHsrRingMulticastFilterResult(TypedDict):
    """Multicast filters by HSR ring."""

    rings: dict[RingName, RingFilters]


def _filter(address: str, mask: str, line: str) -> MulticastFilter:
    entry: MulticastFilter = {}
    for value in (address, mask):
        if has_value(value) and not MAC_ADDRESS_RE.fullmatch(value):
            raise ValueError(f"Invalid multicast filter: {line}")
    if has_value(address):
        entry["address"] = address
    if has_value(mask):
        entry["mask"] = mask
    return entry


def _filters(lines: list[str]) -> RingFilters:
    if (
        len(lines) < 2
        or " ".join(lines[0].split()) != "Filter No. Address Mask"
        or not re.fullmatch("=+", lines[1])
    ):
        raise ValueError(f"Invalid multicast filter heading: {lines[:2]}")
    filters: dict[str, MulticastFilter] = {}
    heading = lines[0].replace("No.", "   ", 1)
    for line in lines[2:]:
        number, address, mask = table_fields(line, heading)
        if not number.isdecimal() or not (address or mask):
            raise ValueError(f"Invalid multicast filter: {line}")
        add(filters, number, _filter(address, mask, line), line)
    if not filters:
        raise ValueError("Missing multicast filters")
    return {"filters": filters}


@register(OS.CISCO_IOSXE, "show hsr ring multicast-filter")
class ShowHsrRingMulticastFilterParser(
    BaseParser[
        ShowHsrRingMulticastFilterResult, "ShowHsrRingMulticastFilterResultWithNulls"
    ]
):
    """Parse show hsr ring multicast-filter."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.REDUNDANCY, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrRingMulticastFilterResult:
        """Read each ring's numbered filters."""
        return {"rings": rings(output, _filters)}
