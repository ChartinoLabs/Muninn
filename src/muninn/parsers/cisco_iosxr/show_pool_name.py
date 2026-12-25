"""Parse IOS-XR show pool ipv4 name <pool-name>."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import MISSING, NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pool_name import ResultWithNulls


PoolName = Annotated[str, SchemaDoc("Address pool name.")]
RangeStart = Annotated[str, SchemaDoc("First address of the allocation range.")]


class AddressRange(TypedDict):
    """Address range and allocation counts."""

    range_end: str
    default_router: NotRequired[str]
    used_addresses: NotRequired[int]
    excluded_addresses: NotRequired[int]
    free_addresses: NotRequired[int]
    blocked: NotRequired[str]


class Pool(TypedDict, total=False):
    """Pool scope, utilization, and address ranges."""

    pool_id: int
    pool_scope: str
    prefix_length: int
    used: int
    excluded: int
    free: int
    total: int
    utilization_percent: int
    ranges: dict[RangeStart, AddressRange]


class Result(TypedDict):
    """Pool allocations by VRF and pool name."""

    vrfs: dict[VrfName, dict[PoolName, Pool]]


def _ranges(lines: Lines) -> dict[str, AddressRange]:
    lines.require("-+")
    ranges: dict[str, AddressRange] = {}
    while start := lines.take(rf"Range Start\s*:\s+({IPV4_ADDRESS})"):
        check_new(ranges, start[1], start[0])
        end = lines.require(rf"Range End\s*:\s+({IPV4_ADDRESS})")
        router = lines.take(rf"Default Router\s*:\s+({IPV4_ADDRESS}|{MISSING})")
        entry = ranges[start[1]] = AddressRange(
            range_end=end[1],
            **numbers(
                used_addresses=lines.require(rf"Used Addresses\s*:\s+{NUMBER}")[1],
                excluded_addresses=lines.require(rf"Excluded Addresses\s*:\s+{NUMBER}")[
                    1
                ],
                free_addresses=lines.require(rf"Free Addresses\s*:\s+{NUMBER}")[1],
            ),
        )
        if router and not placeholder(router[1]):
            entry["default_router"] = router[1]
        blocked = lines.take(r"Blocked\s*:\s+(.+)")
        if blocked and not placeholder(blocked[1]):
            entry["blocked"] = blocked[1]
    if not ranges:
        raise ValueError(lines.line or "Missing address ranges")
    return ranges


def _pool(lines: Lines) -> Pool:
    pool_id = lines.require(rf"Pool Id:\s+{NUMBER}")
    scope = lines.require(r"Pool Scope:\s+(.+)")
    pool = Pool(
        **numbers(
            pool_id=pool_id[1],
            prefix_length=lines.require(rf"Prefix Length:\s+{NUMBER}")[1],
            used=lines.require(rf"Used:\s+{NUMBER}")[1],
            excluded=lines.require(rf"Excl:\s+{NUMBER}")[1],
            free=lines.require(rf"Free:\s+{NUMBER}")[1],
            total=lines.require(rf"Total:\s+{NUMBER}")[1],
            utilization_percent=lines.require(rf"Utilization:\s+{NUMBER}%?")[1],
        )
    )
    if not placeholder(scope[1]):
        pool["pool_scope"] = scope[1]
    if lines.take("Range List:"):
        pool["ranges"] = _ranges(lines)
    return pool


@register(
    OS.CISCO_IOSXR,
    r"show pool ipv4 name (?P<pool_name>\S+)",
    doc_template="show pool ipv4 name <pool-name>",
)
class ShowPoolNameParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show pool ipv4 name <pool-name> output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(vrfs={})
        while lines.line:
            name = lines.require(r"Pool (\S+) Allocations")
            lines.require("-+")
            vrf = lines.require(r"VRF:\s+(\S+)")
            pools = result["vrfs"].setdefault(vrf[1], {})
            check_new(pools, name[1], name[0])
            pools[name[1]] = _pool(lines)
        if not result["vrfs"]:
            raise ValueError("Missing pool allocations")
        return result
