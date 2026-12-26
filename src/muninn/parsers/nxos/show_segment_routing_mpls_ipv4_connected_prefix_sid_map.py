"""Parse 'show segment-routing mpls ipv4 connected-prefix-sid-map' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli import aligned_cells, counts, insert, placeholder
from ._tables import blocks, raw_lines

if TYPE_CHECKING:
    from ...nulls.nxos.show_segment_routing_mpls_ipv4_connected_prefix_sid_map import (
        ShowSegmentRoutingMplsIpv4ConnectedPrefixSidMapResultWithNulls,
    )


TableName = Annotated[str, SchemaDoc("Prefix-SID mapping table name.")]


class MappingEntry(TypedDict, total=False):
    """SID assignment and membership in the configured SRGB."""

    sid: int
    type: str
    range: int
    srgb: str


class VrfEntry(TypedDict):
    """Prefix mappings in each table."""

    tables: dict[TableName, dict[Prefix, MappingEntry]]


class ShowSegmentRoutingMplsIpv4ConnectedPrefixSidMapResult(TypedDict):
    """Prefix-SID tables by VRF."""

    vrfs: dict[VrfName, VrfEntry]


_HEADER = r"Prefix-SID mappings for VRF (\S+) Table (\S+)"
_LEGEND = "*SRGB - Indicates whether Prefix-Sid is within configured SRGB"


@register(OS.CISCO_NXOS, "show segment-routing mpls ipv4 connected-prefix-sid-map")
class ShowSegmentRoutingMplsIpv4ConnectedPrefixSidMapParser(
    BaseParser[
        ShowSegmentRoutingMplsIpv4ConnectedPrefixSidMapResult,
        "ShowSegmentRoutingMplsIpv4ConnectedPrefixSidMapResultWithNulls",
    ]
):
    """Parse 'show segment-routing mpls ipv4 connected-prefix-sid-map' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowSegmentRoutingMplsIpv4ConnectedPrefixSidMapResult:
        """Parse the CLI output."""
        rows = [row.strip() for row in raw_lines(output) if row.strip() != _LEGEND]
        if rows and rows[0] == "Segment-Routing Mpls Prefix-SID Mappings":
            rows.pop(0)
        vrfs: dict[str, VrfEntry] = {}
        for header, body in blocks(rows, _HEADER):
            table: dict[str, MappingEntry] = {}
            insert(
                vrfs.setdefault(header[1], {"tables": {}})["tables"],
                header[2],
                table,
                header[0],
            )
            if not body or " ".join(body[0].split()) != "Prefix SID Type Range SRGB":
                raise ValueError(f"Invalid prefix-SID table: {body[:1]}")
            offsets = tuple(m.start() for m in re.finditer(r"\S+", body[0]))
            for row in body[1:]:
                prefix, sid, kind, span, srgb = aligned_cells(row, offsets)
                if not re.fullmatch(IPV4_PREFIX, prefix):
                    raise ValueError(f"Invalid prefix-SID mapping: {row}")
                data = cast(MappingEntry, counts(("sid", "range"), [sid, span], row))
                if not placeholder(kind):
                    data["type"] = kind
                if not placeholder(srgb):
                    data["srgb"] = srgb
                insert(table, prefix, data, row)
        return {"vrfs": vrfs}
