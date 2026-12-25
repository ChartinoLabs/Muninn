"""Parser for 'show nat64 pools' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    FLAG,
    NUMBER,
    continuation,
    flags,
    insert,
    missing,
    numbers,
    table_lines,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_pools import ShowNat64PoolsResultWithNulls


Protocol = Annotated[str, SchemaDoc("Pool address family, such as IPv4.")]
NatPoolName = Annotated[str, SchemaDoc("NAT pool name.")]
FirstAddress = Annotated[str, SchemaDoc("First IP address in the range.")]


class AddressRange(TypedDict):
    """Individual range and any static route details printed underneath."""

    end_address: str
    static_route_count: NotRequired[int]
    static_routes: NotRequired[list[str]]


class NatPool(TypedDict):
    """Pool summary and optional range breakdown."""

    hsl_id: NotRequired[int]
    is_single_range: NotRequired[bool | str]
    start_address: str
    end_address: str
    address_ranges: NotRequired[dict[FirstAddress, AddressRange]]


class ShowNat64PoolsResult(TypedDict):
    """NAT64 pools keyed by protocol and name."""

    pools_configured: NotRequired[int]
    pools: dict[Protocol, dict[NatPoolName, NatPool]]


_COUNT = re.compile(rf"Pools configured:\s*({NUMBER})")
_POOL = re.compile(rf"(\S+)\s+({NUMBER})\s+(\S+)")
_RANGE = re.compile(rf"({IPV4_ADDRESS})\s+-\s+({IPV4_ADDRESS})")
_SUMMARY = re.compile(rf"({FLAG})\s+\({_RANGE.pattern}\)")
_ROUTES = re.compile(rf"Static Routes for Range:\s*({NUMBER})")


def _add_route(line: str, address_range: AddressRange) -> None:
    if count := _ROUTES.fullmatch(line):
        if "static_routes" in address_range:
            raise ValueError(f"Duplicate route count: {line}")
        if not missing(count[1]):
            address_range["static_route_count"] = int(count[1])
        address_range["static_routes"] = []
    elif IPV4_PREFIX_RE.fullmatch(line) and "static_routes" in address_range:
        if line in address_range["static_routes"]:
            raise ValueError(f"Duplicate static route: {line}")
        address_range["static_routes"].append(line)
    else:
        raise ValueError(f"Unexpected NAT64 pool detail: {line}")


@register(
    OS.CISCO_IOSXE,
    rf"show nat64 pools range (?P<start>{IPV4_ADDRESS}) "
    rf"(?P<end>{IPV4_ADDRESS})(?: routes)?",
    doc_template="show nat64 pools range <start> <end> [routes]",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 pools name (?P<pool>[^\s|]+)(?: routes)?",
    doc_template="show nat64 pools name <pool> [routes]",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 pools hsl-id (?P<hsl_id>\d+)(?: routes)?",
    doc_template="show nat64 pools hsl-id <hsl-id> [routes]",
)
@register(OS.CISCO_IOSXE, "show nat64 pools routes")
@register(OS.CISCO_IOSXE, "show nat64 pools")
class ShowNat64PoolsParser(
    BaseParser[ShowNat64PoolsResult, "ShowNat64PoolsResultWithNulls"]
):
    """Parse 'show nat64 pools' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64PoolsResult:
        """Read each pool summary and attach static routes to the preceding range."""
        lines = table_lines(
            output, "Protocol HSL ID Name", "Is Single Range", "Ranges", "VRF Name"
        )
        result = ShowNat64PoolsResult(pools={})
        pool = None
        address_range = None
        for line in lines:
            if count := _COUNT.fullmatch(line):
                if "pools_configured" in result:
                    raise ValueError(f"Duplicate pool count: {line}")
                if not missing(count[1]):
                    result["pools_configured"] = int(count[1])
            elif pool is not None and (match := _RANGE.fullmatch(line)):
                address_range = AddressRange(end_address=match[2])
                insert(
                    pool.setdefault("address_ranges", {}), match[1], address_range, line
                )
            elif match := _POOL.fullmatch(line):
                single, start, end = continuation(lines, line, _SUMMARY).groups()
                pool = NatPool(
                    **numbers(hsl_id=match[2]),
                    **flags(is_single_range=single),
                    start_address=start,
                    end_address=end,
                )
                insert(result["pools"].setdefault(match[1], {}), match[3], pool, line)
                address_range = None
            elif address_range is not None:
                _add_route(line, address_range)
            else:
                raise ValueError(f"Unexpected NAT64 pool row: {line}")
        if not result["pools"] and result.get("pools_configured") != 0:
            raise ValueError("No NAT64 pools found")
        return result
