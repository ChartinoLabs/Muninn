"""Parse IOS-XE show ip dhcp pool output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_pool import ShowIpDhcpPoolResultWithNulls

FirstAddress = Annotated[str, SchemaDoc("First IP address in the range.")]
PoolName = Annotated[str, SchemaDoc("DHCP pool name.")]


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
    pending_event: NotRequired[str]
    subnet_count: NotRequired[int]
    ranges: NotRequired[dict[FirstAddress, AddressRange]]


ShowIpDhcpPoolResult = dict[PoolName, Pool]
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
        case "Pending event":
            if (event := value.strip()) != "none":
                pool["pending_event"] = event
        case _:
            _range_line(pool, line)


def _range_line(pool: Pool, line: str) -> None:
    if count := re.fullmatch(r"(\S+) subnet is currently in the pool :", line):
        pool["subnet_count"] = int(count[1])
        if pool["subnet_count"] == 0:
            pool.setdefault("ranges", {})
    elif line.startswith("Current index") and "IP address range" in line:
        pool.setdefault("ranges", {})
    elif row := _RANGE.fullmatch(line):
        if row[2] in pool.setdefault("ranges", {}):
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
class ShowIpDhcpPoolParser(
    BaseParser[ShowIpDhcpPoolResult, "ShowIpDhcpPoolResultWithNulls"]
):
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
                pool = Pool()
                result[header[1]] = pool
            elif pool is not None:
                _pool_line(pool, line)
        if not result or any(not p or p == {"ranges": {}} for p in result.values()):
            raise ValueError("Missing DHCP pool data")
        return result
