"""Parse 'ip route print detail' on MikroTik RouterOS."""

from ipaddress import ip_network
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import entry, identifier, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_route_print_detail import (
        IpRoutePrintDetailResultWithNulls,
    )


TableName = Annotated[str, SchemaDoc("Routing table name.")]


class Route(TypedDict):
    """One path with its gateways and routing attributes."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    type: NotRequired[str]
    pref_src: NotRequired[str]
    gateway: NotRequired[list[str]]
    gateway_status: NotRequired[list[str]]
    immediate_gw: NotRequired[list[str]]
    distance: NotRequired[int]
    scope: NotRequired[int]
    target_scope: NotRequired[int]
    vrf_interface: NotRequired[str]
    routing_mark: NotRequired[str]
    check_gateway: NotRequired[str]
    bgp_as_path: NotRequired[str]
    bgp_local_pref: NotRequired[int]
    bgp_origin: NotRequired[str]
    received_from: NotRequired[str]
    suppress_hw_offload: NotRequired[bool]
    local_address: NotRequired[str]


class IpRoutePrintDetailResult(TypedDict):
    """Routes by destination prefix within each printed routing table."""

    routes: NotRequired[dict[Prefix, list[Route]]]
    routing_tables: NotRequired[dict[TableName, dict[Prefix, list[Route]]]]


@register(OS.MIKROTIK_ROUTEROS, "ip route print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip route print terse")
@register(OS.MIKROTIK_ROUTEROS, "ip route print detail without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip route print detail")
class IpRoutePrintDetailParser(
    BaseParser[IpRoutePrintDetailResult, "IpRoutePrintDetailResultWithNulls"]
):
    """Read routes by destination prefix within each printed routing table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> IpRoutePrintDetailResult:
        """Parse 'ip route print detail' output."""
        result = IpRoutePrintDetailResult()
        rows = print_rows(
            output,
            first_field="dst-address",
            lists=("gateway", "immediate-gw", "gateway-status"),
        )
        for line, fields in rows:
            prefix = identifier(fields, "dst-address", line)
            try:
                ip_network(prefix, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid route prefix: {line}") from exc
            table = fields.pop("routing-table", None)
            if populated(table):
                routes = result.setdefault("routing_tables", {}).setdefault(table, {})
            else:
                routes = result.setdefault("routes", {})
            # Different protocols can report the same prefix and gateway.
            paths = routes.setdefault(prefix, [])
            path = entry(Route, fields, line)
            if not fields or path in paths:
                raise ValueError(f"Missing or duplicate route: {line}")
            paths.append(path)
        if not result:
            raise ValueError("No routes found")
        return result
