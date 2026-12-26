"""Parse Cisco ASA ``show ip local pool <pool>``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import add, sparse_row
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_ip_local_pool import ShowIpLocalPoolResultWithNulls


class PoolRange(TypedDict):
    """Range limits and allocation counters."""

    end: str
    mask: NotRequired[str]
    free: NotRequired[int]
    held: NotRequired[int]
    in_use: NotRequired[int]


class ShowIpLocalPoolResult(TypedDict):
    """Pool ranges and address lists."""

    ranges: dict[
        Annotated[str, SchemaDoc("Beginning address of the range.")], PoolRange
    ]
    available_addresses: NotRequired[list[str]]
    in_use_addresses: NotRequired[list[str]]


_RANGE = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS}|{MISSING})"
    + rf"\s+({NUMBER})" * 3
)
_HEADINGS = {
    "Available Addresses:": "available_addresses",
    "In Use Addresses:": "in_use_addresses",
}


@register(
    OS.CISCO_ASA,
    r"show ip local pool (?P<pool>[^\s|]+)",
    doc_template="show ip local pool <pool>",
)
class ShowIpLocalPoolParser(
    BaseParser[ShowIpLocalPoolResult, "ShowIpLocalPoolResultWithNulls"]
):
    """Parser for Cisco ASA ``show ip local pool <pool>``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowIpLocalPoolResult:
        """Parse ``show ip local pool <pool>`` CLI output."""
        result = ShowIpLocalPoolResult(ranges={})
        addresses = None
        gaps = ()
        for line in cli_lines(output):
            if line.split() == "Begin End Mask Free Held In use".split():
                gaps = tuple(
                    line.index(key) - 1
                    for key in ("End", "Mask", "Free", "Held", "In use")
                )
                continue
            if key := _HEADINGS.get(line):
                addresses = []
                add(cast(dict, result), key, addresses, line)
            elif (
                addresses is not None
                and IPV4_ADDRESS_RE.fullmatch(line)
                and line not in addresses
            ):
                addresses.append(line)
            elif addresses is None and (m := _RANGE.fullmatch(sparse_row(line, gaps))):
                entry = PoolRange(end=m[2])
                if not is_unset(m[3]):
                    entry["mask"] = m[3]
                cast(dict, entry).update(
                    counters(("free", "held", "in_use"), *m.groups()[3:])
                )
                add(result["ranges"], m[1], entry, line)
            else:
                raise ValueError(f"Invalid pool row: {line}")
        if not result["ranges"]:
            raise ValueError("No pool ranges")
        return result
