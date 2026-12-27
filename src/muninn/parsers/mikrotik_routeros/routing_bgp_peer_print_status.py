"""Parse 'routing bgp peer print status' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.routing_bgp_peer_print_status import (
        RoutingBgpPeerPrintStatusResultWithNulls,
    )


InstanceName = Annotated[str, SchemaDoc("BGP instance name.")]
PeerName = Annotated[str, SchemaDoc("BGP peer name.")]


class Peer(TypedDict):
    """Peer settings and any negotiated session parameters and counters."""

    flags: NotRequired[list[str]]
    remote_address: NotRequired[str]
    remote_as: NotRequired[str]
    tcp_md5_key: NotRequired[str]
    nexthop_choice: NotRequired[str]
    multihop: NotRequired[bool]
    route_reflect: NotRequired[bool]
    hold_time: NotRequired[str]
    keepalive_time: NotRequired[str]
    ttl: NotRequired[int | str]
    in_filter: NotRequired[str]
    out_filter: NotRequired[str]
    address_families: NotRequired[list[str]]
    update_source: NotRequired[str]
    default_originate: NotRequired[str]
    remove_private_as: NotRequired[bool]
    as_override: NotRequired[bool]
    passive: NotRequired[bool]
    use_bfd: NotRequired[bool]
    remote_id: NotRequired[str]
    local_address: NotRequired[str]
    uptime: NotRequired[str]
    prefix_count: NotRequired[int]
    updates_sent: NotRequired[int]
    updates_received: NotRequired[int]
    withdrawn_sent: NotRequired[int]
    withdrawn_received: NotRequired[int]
    remote_hold_time: NotRequired[str]
    used_hold_time: NotRequired[str]
    used_keepalive_time: NotRequired[str]
    refresh_capability: NotRequired[bool]
    as4_capability: NotRequired[bool]
    state: str


class RoutingBgpPeerPrintStatusResult(TypedDict):
    """BGP peers by instance and peer name."""

    instances: dict[InstanceName, dict[PeerName, Peer]]


@register(OS.MIKROTIK_ROUTEROS, "routing bgp peer print status without-paging")
@register(OS.MIKROTIK_ROUTEROS, "routing bgp peer print status")
class RoutingBgpPeerPrintStatusParser(
    BaseParser[
        RoutingBgpPeerPrintStatusResult, "RoutingBgpPeerPrintStatusResultWithNulls"
    ]
):
    """Read BGP peers by instance and peer name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> RoutingBgpPeerPrintStatusResult:
        """Parse 'routing bgp peer print status' output."""
        instances: dict[str, dict[str, Peer]] = {}
        for line, fields in print_rows(output):
            instance = identifier(fields, "instance", line)
            name = identifier(fields, "name", line)
            add(
                instances.setdefault(instance, {}),
                name,
                entry(Peer, fields, line),
                line,
            )
        if not instances:
            raise ValueError("No BGP peers found")
        return {"instances": instances}
