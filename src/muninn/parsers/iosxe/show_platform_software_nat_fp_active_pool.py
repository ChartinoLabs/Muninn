"""Parse IOS-XE forwarding processor NAT pools."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._platform_nat_fp import STATS, config_blocks, config_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_fp_active_pool import (
        ShowPlatformSoftwareNatFpActivePoolResultWithNulls,
    )


PoolId = Annotated[str, SchemaDoc("NAT pool ID.")]
StartAddress = Annotated[str, SchemaDoc("First address in the pool range.")]


class Pool(TypedDict, total=False):
    """NAT pool configuration, address ranges, and last update."""

    name: str
    type: str
    mask: str
    flags: list[str]
    acct_name: str
    address_range_blocks: int
    address_ranges: dict[StartAddress, str]
    last_stats_update: str
    last_refcount_value: int


class ShowPlatformSoftwareNatFpActivePoolResult(TypedDict):
    """Pools indexed by ID."""

    pools: dict[PoolId, Pool]


_HEADER = (
    r"ID:\s*(\d+),\s*Name:\s*(?P<name>[^,]*),\s*"
    r"Type:\s*(?P<type>[^,]*),\s*Mask:\s*(?P<mask>.*)"
)
_FIELDS = (
    *STATS,
    re.compile(r"Flags:\s*(?P<flags>.*),\s*Acct name:\s*(?P<acct_name>.*)"),
    re.compile(r"Address range blocks:\s*(?P<address_range_blocks>.*)"),
)
_RANGE = re.compile(rf"Start:\s*({IPV4_ADDRESS}),\s*End:\s*({IPV4_ADDRESS})")


@register(OS.CISCO_IOSXE, "show platform software nat fp active pool")
class ShowPlatformSoftwareNatFpActivePoolParser(
    BaseParser[
        ShowPlatformSoftwareNatFpActivePoolResult,
        "ShowPlatformSoftwareNatFpActivePoolResultWithNulls",
    ]
):
    """Parse forwarding processor NAT pools."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatFpActivePoolResult:
        """Keep each address range as its printed start and end."""
        pools: dict[str, Pool] = {}
        for header, lines in config_blocks(output, "pool", _HEADER):
            ranges: dict[str, str] = {}
            settings: list[str] = []
            for line in lines:
                if row := _RANGE.fullmatch(line):
                    add(ranges, row[1], row[2], line)
                else:
                    settings.append(line)
            fields = config_fields(header, settings, _FIELDS, {"address_range_blocks"})
            if ranges:
                fields["address_ranges"] = ranges
            add(pools, header[1], cast(Pool, fields), header[0])
        return {"pools": pools}
