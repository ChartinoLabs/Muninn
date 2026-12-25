"""Parser for 'show nat64 mappings dynamic' on IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    MISSING,
    NUMBER,
    continuation,
    insert,
    match_row,
    missing,
    numbers,
    table_lines,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_mappings_dynamic import (
        ShowNat64MappingsDynamicResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("NAT64 mapping direction.")]
DynamicId = Annotated[str, SchemaDoc("ID next to the mapping direction.")]


class DynamicMapping(TypedDict):
    """Dynamic mapping with pool flags and redundancy group identifiers."""

    access_list: NotRequired[str]
    pool: NotRequired[str]
    flags: NotRequired[str]
    address: NotRequired[
        Annotated[str, SchemaDoc("Unlabeled IPv4 address after the flags.")]
    ]
    rg_id: NotRequired[int]
    mapping_id: NotRequired[int]


class ShowNat64MappingsDynamicResult(TypedDict):
    """Dynamic mappings by direction and ID."""

    dynamic_mappings_configured: NotRequired[int]
    dynamic_mappings: dict[Direction, dict[DynamicId, DynamicMapping]]


_COUNT = re.compile(rf"Dynamic mappings configured:\s*({NUMBER})")
_MAPPING = re.compile(r"(\S+)\s+(\d+)\s+(\S+?)\s*NULL")
_POOL = re.compile(
    rf"(\S+?)(?:\s+|(?=0x))(0x[\da-fA-F]+|{MISSING})\s+({IPV4_ADDRESS}|{MISSING})\s+\(none\)"
)
_IDS = re.compile(rf"({NUMBER})\s+({NUMBER})")


def _mapping(lines: Iterator[str], line: str, acl: str) -> DynamicMapping:
    pool, flags, address = continuation(lines, line, _POOL).groups()
    rg_id, mapping_id = continuation(lines, line, _IDS).groups()
    entry = DynamicMapping(**numbers(rg_id=rg_id, mapping_id=mapping_id))
    if not missing(acl):
        entry["access_list"] = acl
    if not missing(pool):
        entry["pool"] = pool
    if not missing(flags):
        entry["flags"] = flags
    if not missing(address):
        entry["address"] = address
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show nat64 mappings dynamic id (?P<id>\d+)",
    doc_template="show nat64 mappings dynamic id <id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 mappings dynamic list (?P<access_list>[^\s|]+)",
    doc_template="show nat64 mappings dynamic list <access-list>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 mappings dynamic pool (?P<pool>[^\s|]+)",
    doc_template="show nat64 mappings dynamic pool <pool>",
)
@register(OS.CISCO_IOSXE, "show nat64 mappings dynamic")
class ShowNat64MappingsDynamicParser(
    BaseParser[
        ShowNat64MappingsDynamicResult, "ShowNat64MappingsDynamicResultWithNulls"
    ]
):
    """Parse 'show nat64 mappings dynamic' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64MappingsDynamicResult:
        """Read the configured count and three-line dynamic mapping entries."""
        lines = table_lines(
            output,
            "Direction ID ACL",
            "Pool Flags",
            "RG ID Mapping ID",
            wrap_before=r"NULL\b|0x[\da-fA-F]+\s",
        )
        result = ShowNat64MappingsDynamicResult(dynamic_mappings={})
        for line in lines:
            if count := _COUNT.fullmatch(line):
                if "dynamic_mappings_configured" in result:
                    raise ValueError(f"Duplicate count: {line}")
                if not missing(count[1]):
                    result["dynamic_mappings_configured"] = int(count[1])
                continue
            direction, identifier, acl = match_row(_MAPPING, line).groups()
            entry = _mapping(lines, line, acl)
            insert(
                result["dynamic_mappings"].setdefault(direction, {}),
                identifier,
                entry,
                line,
            )
        if (
            not result["dynamic_mappings"]
            and result.get("dynamic_mappings_configured") != 0
        ):
            raise ValueError("No dynamic NAT64 mappings found")
        return result
