"""Parse Junos 'show lacp statistics interfaces <interface>' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.juniper_junos._interface_tables import (
    LACP_HEADING,
    LacpStatistics,
    blocks,
    insert,
    interface_name,
    lacp_row,
    lines_for,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_lacp_statistics_interfaces import (
        ShowLacpStatisticsInterfacesResultWithNulls,
    )


class ShowLacpStatisticsInterfacesResult(TypedDict):
    """LACP statistics keyed by aggregate and member interface."""

    aggregated_interfaces: dict[InterfaceName, dict[InterfaceName, LacpStatistics]]


@register(
    OS.JUNIPER_JUNOS,
    r"show lacp statistics interfaces (?P<interface>[a-zA-Z][\w./:-]*)",
    doc_template="show lacp statistics interfaces <interface>",
)
class ShowLacpStatisticsInterfacesParser(
    BaseParser[
        ShowLacpStatisticsInterfacesResult,
        "ShowLacpStatisticsInterfacesResultWithNulls",
    ]
):
    """Read show lacp statistics interfaces <interface> on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpStatisticsInterfacesResult:
        """Read per-member counters under each aggregate heading."""
        lines = lines_for(output, r"show lacp statistics interfaces \S+")
        aggregates: dict[str, dict[str, LacpStatistics]] = {}
        for block in blocks(unwrap_names(lines), "Aggregated interface:"):
            header = re.fullmatch(r"Aggregated interface:\s+(\S+)", block[0])
            if (
                not header
                or len(block) < 3
                or " ".join(block[1].split()) != LACP_HEADING
            ):
                raise ValueError(f"Invalid LACP statistics table: {block[0]}")
            members: dict[str, LacpStatistics] = {}
            for line in block[2:]:
                name, row = lacp_row(line, block[1])
                insert(members, name, row, line)
            insert(aggregates, interface_name(header[1]), members, block[0])
        if not aggregates:
            raise ValueError("No aggregates found")
        return {"aggregated_interfaces": aggregates}
