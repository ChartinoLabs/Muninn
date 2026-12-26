"""Parse IOS-XE NAT QFP client counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import (
    add,
    cli_lines,
)
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_fp_active_qfp_stats import (
        ShowPlatformSoftwareNatFpActiveQfpStatsResultWithNulls,
    )


ClientItem = Annotated[str, SchemaDoc("NAT client item, such as 'static mapping'.")]
Operation = Annotated[str, SchemaDoc("Operation label, such as 'add' or 'ack'.")]


class ShowPlatformSoftwareNatFpActiveQfpStatsResult(TypedDict):
    """Counters by client item and operation."""

    client_stats: dict[ClientItem, dict[Operation, int]]


@register(OS.CISCO_IOSXE, "show platform software nat fp active qfp-stats")
class ShowPlatformSoftwareNatFpActiveQfpStatsParser(
    BaseParser[
        ShowPlatformSoftwareNatFpActiveQfpStatsResult,
        "ShowPlatformSoftwareNatFpActiveQfpStatsResultWithNulls",
    ]
):
    """Parse NAT QFP client counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatFpActiveQfpStatsResult:
        """Read NAT QFP client counters."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Dump NAT QFP client stats")
        stats: dict[str, dict[str, int]] = {}
        while lines.rows:
            row = lines.expect(r"([^:,]+?)\s+(\S+:\s*.+)")
            counts: dict[str, int] = {}
            seen: set[str] = set()
            for item in row[2].split(","):
                match = re.fullmatch(rf"\s*([\w-]+):\s*{NUMBER}", item)
                if not match or match[1] in seen:
                    raise ValueError(f"Invalid NAT counter: {row[0]}")
                seen.add(match[1])
                if match[2]:
                    counts[match[1]] = int(match[2])
            add(stats, row[1], counts, row[0])
        if not stats:
            raise ValueError("Missing NAT QFP client statistics")
        return {"client_stats": stats}
