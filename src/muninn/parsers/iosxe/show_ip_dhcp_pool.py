"""Parse IOS-XE show ip dhcp pool output."""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag


class AddressRange(TypedDict):
    """Pool range keyed by first address."""

    current_index: str
    last_address: str
    leased: int
    excluded: int
    total: int


class Pool(TypedDict):
    """DHCP pool utilization and subnets."""

    utilization_high: NotRequired[int]
    utilization_low: NotRequired[int]
    subnet_size_first: NotRequired[int]
    subnet_size_next: NotRequired[int]
    total_addresses: NotRequired[int]
    leased_addresses: NotRequired[int]
    excluded_addresses: NotRequired[int]
    subnet_count: NotRequired[int]
    ranges: dict[str, AddressRange]


ShowIpDhcpPoolResult = dict[str, Pool]
_RANGE = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+-\s+({IPV4_ADDRESS})"
    r"\s+(\d+)\s*/\s*(\d+)\s*/\s*(\d+)"
)


def _pool_line(pool: Pool, line: str) -> None:
    key, _, value = line.partition(":")
    match key.strip():
        case "Utilization mark (high/low)":
            pool["utilization_high"], pool["utilization_low"] = map(
                int, value.split("/")
            )
        case "Subnet size (first/next)":
            pool["subnet_size_first"], pool["subnet_size_next"] = map(
                int, value.split("/")
            )
        case "Total addresses":
            pool["total_addresses"] = int(value)
        case "Leased addresses":
            pool["leased_addresses"] = int(value)
        case "Excluded addresses":
            pool["excluded_addresses"] = int(value)
        case _:
            if count := re.fullmatch(r"(\S+) subnet is currently in the pool :", line):
                pool["subnet_count"] = int(count[1])
            elif row := _RANGE.fullmatch(line):
                if row[2] in pool["ranges"]:
                    raise ValueError(f"Repeated range: {line}")
                pool["ranges"][row[2]] = AddressRange(
                    current_index=row[1],
                    last_address=row[3],
                    leased=int(row[4]),
                    excluded=int(row[5]),
                    total=int(row[6]),
                )
            elif re.match(rf"(?:\S+\s+)?{IPV4_ADDRESS}(?:\s|$)", line):
                raise ValueError(f"Malformed range: {line}")


@register(OS.CISCO_IOSXE, r"show ip dhcp pool")
class ShowIpDhcpPoolParser(BaseParser[ShowIpDhcpPoolResult]):
    """Parse show ip dhcp pool."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpPoolResult:
        """Extract show ip dhcp pool data."""
        result: ShowIpDhcpPoolResult = {}
        pool = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Pool "):
                header = re.fullmatch(r"Pool\s+(\S(?:.*\S)?)\s+:", line)
                if not header or header[1] in result:
                    raise ValueError(f"Invalid pool: {line}")
                pool = Pool(ranges={})
                result[header[1]] = pool
            elif pool is not None:
                _pool_line(pool, line)
        if not result or any(len(p) == 1 and not p["ranges"] for p in result.values()):
            raise ValueError("Missing DHCP pool data")
        return result
