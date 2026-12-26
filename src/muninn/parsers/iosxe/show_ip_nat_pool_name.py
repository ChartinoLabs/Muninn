"""Parse IOS-XE show ip nat pool name output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nat_pool_name import (
        ShowIpNatPoolNameResultWithNulls,
    )


PoolName = Annotated[str, SchemaDoc("NAT pool name.")]
Resource = Annotated[str, SchemaDoc("Resource in the pool, such as TCP Low Ports.")]


class Allocation(TypedDict):
    """Allocation counters for a pool resource."""

    assigned: NotRequired[int]
    available: NotRequired[int]


class Pool(TypedDict):
    """Pool ID and allocation counters."""

    id: NotRequired[int]
    resources: dict[Resource, Allocation]


class ShowIpNatPoolNameResult(TypedDict):
    """Named pools and the printed bounds of each port range."""

    pools: dict[PoolName, Pool]
    low_ports_less_than: NotRequired[int]
    high_ports_greater_than_or_equal_to: NotRequired[int]


def _allocation_rows(output: str) -> list[str]:
    """Identify a single right-aligned count by its column end."""
    rows = cli_lines(output, aligned=True)
    if len(rows) > 2 and re.fullmatch(r"\s*Assigned\s+Available", rows[2]):
        boundary = rows[2].index("Available")
        for i, row in enumerate(rows[3:], 3):
            match = re.fullmatch(
                rf"(\s*(?:Addresses|\S+ (?:Low|High) Ports))\s+(\d+|{PLACEHOLDER})", row
            )
            if match:
                counts = f"- {match[2]}" if match.end() > boundary else f"{match[2]} -"
                rows[i] = f"{match[1]} {counts}"
    return rows


@register(
    OS.CISCO_IOSXE,
    r"show ip nat pool name (?P<pool_name>[^\s|]+)",
    doc_template="show ip nat pool name <pool-name>",
)
class ShowIpNatPoolNameParser(
    BaseParser[ShowIpNatPoolNameResult, "ShowIpNatPoolNameResultWithNulls"]
):
    """Read address and port usage in a named NAT pool."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowIpNatPoolNameResult:
        """Parse show ip nat pool name output."""
        lines = Lines("\n".join(_allocation_rows(output)))
        lines.expect("NAT Pool Statistics")
        header = lines.expect(rf"Pool name (\S+), id {NUMBER}")
        pool = Pool(resources={})
        if header[2]:
            pool["id"] = int(header[2])
        lines.expect(r"Assigned\s+Available")
        while row := lines.take(
            rf"(Addresses|\S+ (?:Low|High) Ports)\s+{NUMBER}\s+{NUMBER}"
        ):
            entry = Allocation()
            if row[2]:
                entry["assigned"] = int(row[2])
            if row[3]:
                entry["available"] = int(row[3])
            add(pool["resources"], row[1], entry, row[0])
        result = ShowIpNatPoolNameResult(pools={header[1]: pool})
        if limits := lines.take(
            r"\(Low ports are less than (\d+)\. "
            r"High ports are greater than or equal to (\d+)\.\)"
        ):
            result["low_ports_less_than"] = int(limits[1])
            result["high_ports_greater_than_or_equal_to"] = int(limits[2])
        lines.finish()
        if not pool["resources"]:
            raise ValueError(f"Missing allocations: {header[0]}")
        return result
