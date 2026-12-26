"""Parse IOS-XE show mdns-sd location-group detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._mdns_sd import labeled_fields
from muninn.parsers.iosxe._multicast import CELL, counter, table_rows, unset
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_location_group_detail import (
        ShowMdnsSdLocationGroupDetailResultWithNulls,
    )


LocationGroupId = Annotated[str, SchemaDoc("Location group ID.")]


class VlanGroups(TypedDict):
    """Reported group count and member ports by location group ID."""

    number_of_lgs: NotRequired[int]
    location_groups: dict[LocationGroupId, list[str]]


class ShowMdnsSdLocationGroupDetailResult(TypedDict):
    """Trusted trunks, VLAN range, and per-VLAN location groups."""

    trusted_trunks: NotRequired[list[str]]
    vlan_range: NotRequired[str]
    total_number_of_location_groups: NotRequired[int]
    vlans: dict[VlanId, VlanGroups]


def _ports(value: str, line: str) -> list[str]:
    if unset(value):
        return []
    ports = []
    for item in value.removesuffix(",").split(","):
        port = item.strip()
        if not INTERFACE_NAME_RE.fullmatch(port):
            raise ValueError(f"Invalid location group port: {line}")
        ports.append(canonical_interface_name(port, os=OS.CISCO_IOSXE))
    return ports


def _vlans(lines: list[str], group_column: int) -> dict[str, VlanGroups]:
    vlans: dict[str, VlanGroups] = {}
    for line in lines:
        row = re.fullmatch(rf"(\d+)\s+(?:({CELL})\s+)?(\d+)(?:\s+(.+))?", line)
        if not row or (not row[2] and row.start(3) < group_column):
            raise ValueError(f"Invalid location group: {line}")
        vlan, count, lg_id, ports = row.groups("")
        groups = vlans.setdefault(vlan, VlanGroups(location_groups={}))
        if (number := counter(count, line)) is not None:
            if groups.get("number_of_lgs", number) != number:
                raise ValueError(f"Conflicting location group counts: {line}")
            groups["number_of_lgs"] = number
        add(groups["location_groups"], lg_id, _ports(ports, line), line)
    return vlans


@register(OS.CISCO_IOSXE, "show mdns-sd location-group detail")
class ShowMdnsSdLocationGroupDetailParser(
    BaseParser[
        ShowMdnsSdLocationGroupDetailResult,
        "ShowMdnsSdLocationGroupDetailResultWithNulls",
    ]
):
    """Parse show mdns-sd location-group detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdLocationGroupDetailResult:
        """Keep the printed total independently of the per-VLAN counts."""
        lines = [
            line
            for line in cli_lines(output, aligned=True)
            if not re.fullmatch(r"\s*=+", line)
        ]
        start = next(
            (i for i, line in enumerate(lines) if line.lstrip().startswith("VLAN ")),
            len(lines),
        )
        fields = labeled_fields(
            lines[:start],
            {
                "Trusted Trunks": "trusted_trunks",
                "Vlan's": "vlan_range",
                "Total Number of Location Groups": "total_number_of_location_groups",
            },
            {"total_number_of_location_groups"},
        )
        rows = table_rows(
            lines[start:], "VLAN NUMBER OF LGs LG ID Ports in LG's", wrap_column="LG ID"
        )
        result = cast(ShowMdnsSdLocationGroupDetailResult, fields)
        result["vlans"] = _vlans(rows, lines[start].index("LG ID"))
        if "trusted_trunks" in fields:
            trunks = str(fields["trusted_trunks"])
            result["trusted_trunks"] = _ports(trunks, f"Trusted Trunks : {trunks}")
        return result
