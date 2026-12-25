"""Parser for 'show nat64 mappings static' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    FLAG,
    IPV6_ADDRESS,
    NUMBER,
    continuation,
    flags,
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
    from muninn.nulls.iosxe.show_nat64_mappings_static import (
        ShowNat64MappingsStaticResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("NAT64 mapping direction.")]
KeyAddress = Annotated[str, SchemaDoc("Key address of the static mapping.")]
Protocol = Annotated[str, SchemaDoc("Transport protocol.")]
KeyPort = Annotated[str, SchemaDoc("Key port of the static mapping.")]


class StaticMapping(TypedDict):
    """Translated endpoint, redundancy group, and validity."""

    non_key_address: str
    non_key_port: NotRequired[int]
    rg_id: NotRequired[int]
    mapping_id: NotRequired[int]
    is_valid: NotRequired[bool | str]


class AddressMappings(TypedDict):
    """An address can have both a direct mapping and protocol-specific ports."""

    address_mapping: NotRequired[StaticMapping]
    protocols: NotRequired[dict[Protocol, dict[KeyPort, StaticMapping]]]


class ShowNat64MappingsStaticResult(TypedDict):
    """Static mappings keyed by direction and key address."""

    static_mappings_configured: NotRequired[int]
    static_mappings: dict[Direction, dict[KeyAddress, AddressMappings]]


_COUNT = re.compile(rf"Static mappings configured:\s*({NUMBER})")
_KEY = re.compile(rf"(\S+)\s+(\S+)\s+({IPV6_ADDRESS})(?:\s+\((\d+)\))?")
_NON_KEY = re.compile(rf"({IPV4_ADDRESS})(?:\s+\(({NUMBER})\))?")
_IDS = re.compile(rf"({NUMBER})\s+({NUMBER})\s+({FLAG})")


@register(OS.CISCO_IOSXE, "show nat64 mappings static")
class ShowNat64MappingsStaticParser(
    BaseParser[ShowNat64MappingsStaticResult, "ShowNat64MappingsStaticResultWithNulls"]
):
    """Parse 'show nat64 mappings static' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64MappingsStaticResult:
        """Group address and port mappings under their shared key address."""
        lines = table_lines(
            output,
            "Direction Protocol Address (Port, if any)",
            "Non-key Address (Port, if any)",
            "RG ID Mapping ID Is Valid",
        )
        count = match_row(_COUNT, next(lines, ""))
        mappings: dict[str, dict[str, AddressMappings]] = {}
        for line in lines:
            direction, protocol, address, port = match_row(_KEY, line).groups()
            non_key, non_key_port = continuation(lines, line, _NON_KEY).groups()
            rg_id, mapping_id, valid = continuation(lines, line, _IDS).groups()
            entry = StaticMapping(
                non_key_address=non_key,
                **numbers(
                    rg_id=rg_id, mapping_id=mapping_id, non_key_port=non_key_port
                ),
                **flags(is_valid=valid),
            )
            target = mappings.setdefault(direction, {}).setdefault(address, {})
            if missing(protocol) and port is None:
                if "address_mapping" in target:
                    raise ValueError(f"Duplicate static mapping: {line}")
                target["address_mapping"] = entry
            elif not missing(protocol) and port:
                ports = target.setdefault("protocols", {}).setdefault(protocol, {})
                insert(ports, port, entry, line)
            else:
                raise ValueError(f"Incomplete protocol and port: {line}")
        if not mappings and count[1] != "0":
            raise ValueError("No static NAT64 mappings found")
        return ShowNat64MappingsStaticResult(
            static_mappings=mappings, **numbers(static_mappings_configured=count[1])
        )
