"""Parse 'routing ospf interface print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, interface_name, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.routing_ospf_interface_print_terse import (
        RoutingOspfInterfacePrintTerseResultWithNulls,
    )


InstanceId = Annotated[str, SchemaDoc("OSPF interface instance ID.")]
ScopedAddress = Annotated[
    str, SchemaDoc("OSPF address including its interface suffix.")
]


class OspfInterface(TypedDict):
    """Interface settings and any reported operational state."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    area: NotRequired[str]
    state: NotRequired[str]
    network_type: str
    cost: NotRequired[int]
    priority: NotRequired[int]
    authentication: NotRequired[str]
    authentication_key: NotRequired[str]
    authentication_key_id: NotRequired[int]
    retransmit_interval: NotRequired[str]
    transmit_delay: NotRequired[str]
    hello_interval: NotRequired[str]
    dead_interval: NotRequired[str]
    use_bfd: NotRequired[bool]


class RoutingOspfInterfacePrintTerseResult(TypedDict):
    """OSPF interfaces by instance and name or by scoped address."""

    instances: NotRequired[dict[InstanceId, dict[InterfaceName, OspfInterface]]]
    addresses: NotRequired[dict[ScopedAddress, OspfInterface]]


@register(OS.MIKROTIK_ROUTEROS, "routing ospf interface print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "routing ospf interface print terse")
class RoutingOspfInterfacePrintTerseParser(
    BaseParser[
        RoutingOspfInterfacePrintTerseResult,
        "RoutingOspfInterfacePrintTerseResultWithNulls",
    ]
):
    """Read OSPF interfaces by instance and name or by scoped address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> RoutingOspfInterfacePrintTerseResult:
        """Parse 'routing ospf interface print terse' output."""
        result = RoutingOspfInterfacePrintTerseResult()
        for line, fields in print_rows(output):
            if "interface" in fields:
                instance = identifier(fields, "instance-id", line)
                key = interface_name(identifier(fields, "interface", line))
                interfaces = result.setdefault("instances", {}).setdefault(instance, {})
            else:
                key = identifier(fields, "address", line)
                interfaces = result.setdefault("addresses", {})
            add(interfaces, key, entry(OspfInterface, fields, line), line)
        if not result:
            raise ValueError("No OSPF interfaces found")
        return result
