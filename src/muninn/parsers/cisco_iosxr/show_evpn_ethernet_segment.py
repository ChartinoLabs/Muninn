"""Parse IOS-XR 'show evpn ethernet-segment'."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_ethernet_segment import (
        ShowEvpnEthernetSegmentResultWithNulls,
    )

SegmentPort = Annotated[
    str, SchemaDoc("Interface name, pseudowire identifier or VFI name.")
]


ESI_RE = re.compile(r"(?:[a-fA-F0-9]{4}\.){4}[a-fA-F0-9]{4}")


class Segment(TypedDict):
    """Ethernet segment keyed by its interface."""

    esi: NotRequired[str]
    nexthops: list[str]


def is_address(line: str) -> bool:
    """Recognize a standalone IP next hop without changing its spelling."""
    try:
        ip_address(line)
    except ValueError:
        return False
    return True


def segment_row(line: str) -> tuple[str, Segment] | None:
    """Identify an Ethernet segment, including interfaces without an ESI."""
    if not re.match(r"^(?:N/A\s|[a-fA-F0-9]{4}\.)", line):
        return None
    esi, port, hop = line.split()
    entry: Segment = {"nexthops": [hop]}
    if esi != "N/A":
        if not ESI_RE.fullmatch(esi):
            raise ValueError(line)
        entry["esi"] = esi
    return canonical_interface_name(port, os=OS.CISCO_IOSXR), entry


@register(OS.CISCO_IOSXR, "show evpn ethernet-segment")
class ShowEvpnEthernetSegmentParser(
    BaseParser[dict[SegmentPort, Segment], "ShowEvpnEthernetSegmentResultWithNulls"]
):
    """Parse evpn ethernet-segment output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> dict[SegmentPort, Segment]:
        """Extract evpn ethernet-segment data."""
        rows: dict[SegmentPort, Segment] = {}
        current: Segment | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if row := segment_row(line):
                port, current = row
                if port in rows:
                    raise ValueError(f"Repeated segment: {port}")
                rows[port] = current
            elif is_address(line):
                if current is None:
                    raise ValueError(f"Orphan segment next hop: {line}")
                current["nexthops"].append(line)
        if not rows and "Ethernet Segment Id" not in output:
            raise ValueError("Missing segment table")
        return rows
