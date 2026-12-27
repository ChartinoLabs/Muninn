"""Parse 'routing ospf neighbor print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborRouterId, OspfProcessId
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, interface_name, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.routing_ospf_neighbor_print import (
        RoutingOspfNeighborPrintResultWithNulls,
    )


class Neighbor(TypedDict):
    """Adjacency state and counters for one OSPF neighbor."""

    address: str
    priority: NotRequired[int]
    dr_address: NotRequired[str]
    backup_dr_address: NotRequired[str]
    state: str
    state_changes: NotRequired[int]
    ls_retransmits: NotRequired[int]
    ls_requests: NotRequired[int]
    db_summaries: NotRequired[int]
    adjacency: NotRequired[str]


class RoutingOspfNeighborPrintResult(TypedDict):
    """OSPF neighbors by instance, router ID, and local interface."""

    instances: dict[
        OspfProcessId, dict[NeighborRouterId, dict[LocalInterface, Neighbor]]
    ]


@register(OS.MIKROTIK_ROUTEROS, "routing ospf neighbor print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "routing ospf neighbor print terse")
@register(OS.MIKROTIK_ROUTEROS, "routing ospf neighbor print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "routing ospf neighbor print")
class RoutingOspfNeighborPrintParser(
    BaseParser[
        RoutingOspfNeighborPrintResult, "RoutingOspfNeighborPrintResultWithNulls"
    ]
):
    """Read OSPF neighbors by instance, router ID, and local interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> RoutingOspfNeighborPrintResult:
        """Parse 'routing ospf neighbor print' output."""
        instances: dict[str, dict[str, dict[str, Neighbor]]] = {}
        for line, fields in print_rows(output):
            instance = identifier(fields, "instance", line)
            router = identifier(fields, "router-id", line)
            name = interface_name(identifier(fields, "interface", line))
            links = instances.setdefault(instance, {}).setdefault(router, {})
            add(links, name, entry(Neighbor, fields, line), line)
        if not instances:
            raise ValueError("No OSPF neighbors found")
        return {"instances": instances}
