"""Parse IOS-XE FED NAT pool address ranges."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_access import fed_lines
from ._fed_route_nat import nat_rows, total
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_nat_pools import (
        ShowFedNatPoolsResultWithNulls,
    )


PoolId = Annotated[str, SchemaDoc("NAT pool ID.")]
StartAddress = Annotated[str, SchemaDoc("First address in the pool range.")]


class Pool(TypedDict):
    """Pool name and ending address for each starting address."""

    pool_name: str
    ranges: dict[StartAddress, str]


class ShowFedNatPoolsResult(TypedDict):
    """NAT pools and printed total."""

    pools: dict[PoolId, Pool]
    number_of_pools: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) nat pools",
    doc_template="show platform software fed switch <switch> nat pools",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) nat pools",
    doc_template="show platform software fed <mode> nat pools",
)
class ShowFedNatPoolsParser(
    BaseParser[ShowFedNatPoolsResult, "ShowFedNatPoolsResultWithNulls"]
):
    """Parse FED NAT pool address ranges."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNatPoolsResult:
        """Read NAT pool address ranges."""
        lines = fed_lines(output)
        result = ShowFedNatPoolsResult(pools={})
        for row in nat_rows(
            lines, "Pool ID | Pool Name | Start Addr | End Addr |", "id name start end"
        ):
            key = row.key("id")
            name = row.key("name", r"\S+")
            pool = result["pools"].setdefault(key, Pool(pool_name=name, ranges={}))
            if pool["pool_name"] != name:
                raise ValueError(f"Conflicting pool name: {row.line}")
            add(
                pool["ranges"],
                row.key("start", IPV4_ADDRESS),
                row.key("end", IPV4_ADDRESS),
                row.line,
            )
        count = total(lines, "Pools", populated=bool(result["pools"]))
        if count is not None:
            result["number_of_pools"] = count
        lines.finish()
        return result
