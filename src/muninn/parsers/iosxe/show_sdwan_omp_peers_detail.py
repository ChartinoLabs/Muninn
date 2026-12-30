"""Parser for 'show sdwan omp peers detail' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import insert, read_field, read_properties, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_peers_detail import (
        ShowSdwanOmpPeersDetailResultWithNulls,
    )


TenantId = Annotated[str, SchemaDoc("SD-WAN tenant ID.")]


class OmpPeerDetail(TypedDict):
    """Reported peer attributes and OMP message and route counters."""

    type: NotRequired[str]
    region_id: NotRequired[str]
    state: NotRequired[str]
    last_uptime: NotRequired[str]
    last_downtime: NotRequired[str]
    uptime: NotRequired[str]
    graceful_restart: NotRequired[str]
    refresh: NotRequired[str]
    legit: NotRequired[bool]
    control_up: NotRequired[bool]
    staging: NotRequired[bool]
    domain_id: NotRequired[int]
    site_id: NotRequired[int]
    overlay_id: NotRequired[int]
    version: NotRequired[int]
    upcount: NotRequired[int]
    downcount: NotRequired[int]
    hold_time: NotRequired[int]
    graceful_restart_interval: NotRequired[int]
    hello_sent: NotRequired[int]
    hello_send_failures: NotRequired[int]
    hello_received: NotRequired[int]
    handshake_sent: NotRequired[int]
    handshake_received: NotRequired[int]
    alert_sent: NotRequired[int]
    alert_send_failures: NotRequired[int]
    alert_received: NotRequired[int]
    inform_sent: NotRequired[int]
    inform_received: NotRequired[int]
    update_sent: NotRequired[int]
    update_received: NotRequired[int]
    policy_sent: NotRequired[int]
    policy_received: NotRequired[int]
    total_packets_sent: NotRequired[int]
    total_packets_received: NotRequired[int]
    routes_received: NotRequired[int]
    routes_installed: NotRequired[int]
    routes_sent: NotRequired[int]
    routes_received_ipv6: NotRequired[int]
    routes_installed_ipv6: NotRequired[int]
    routes_sent_ipv6: NotRequired[int]
    tlocs_received: NotRequired[int]
    tlocs_installed: NotRequired[int]
    tlocs_sent: NotRequired[int]
    services_received: NotRequired[int]
    services_installed: NotRequired[int]
    services_sent: NotRequired[int]
    services_received_ipv6: NotRequired[int]
    services_installed_ipv6: NotRequired[int]
    services_sent_ipv6: NotRequired[int]
    mcast_routes_received: NotRequired[int]
    mcast_routes_installed: NotRequired[int]
    mcast_routes_sent: NotRequired[int]
    l2_services_received: NotRequired[int]
    l2_services_installed: NotRequired[int]
    l2_services_sent: NotRequired[int]
    l2_routes_received: NotRequired[int]
    l2_routes_installed: NotRequired[int]
    l2_routes_sent: NotRequired[int]


class ShowSdwanOmpPeersDetailResult(TypedDict):
    """Peers grouped by tenant ID and peer address."""

    tenants: dict[TenantId, dict[NeighborAddress, OmpPeerDetail]]


_FIELDS = {
    "type": "token",
    "region-id": "token",
    "state": "token",
    "last-uptime": "token",
    "last-downtime": "token",
    "uptime": "token",
    "graceful-restart": "token",
    "refresh": "token",
    "legit": "boolean",
    "control-up": "boolean",
    "staging": "boolean",
    "domain-id": "number",
    "site-id": "number",
    "overlay-id": "number",
    "version": "number",
    "upcount": "number",
    "downcount": "number",
    "hold-time": "number",
    "graceful-restart-interval": "number",
    "hello-sent": "number",
    "hello-send-failures": "number",
    "hello-received": "number",
    "handshake-sent": "number",
    "handshake-received": "number",
    "alert-sent": "number",
    "alert-send-failures": "number",
    "alert-received": "number",
    "inform-sent": "number",
    "inform-received": "number",
    "update-sent": "number",
    "update-received": "number",
    "policy-sent": "number",
    "policy-received": "number",
    "total-packets-sent": "number",
    "total-packets-received": "number",
    "routes-received": "number",
    "routes-installed": "number",
    "routes-sent": "number",
    "routes-received-ipv6": "number",
    "routes-installed-ipv6": "number",
    "routes-sent-ipv6": "number",
    "tlocs-received": "number",
    "tlocs-installed": "number",
    "tlocs-sent": "number",
    "services-received": "number",
    "services-installed": "number",
    "services-sent": "number",
    "services-received-ipv6": "number",
    "services-installed-ipv6": "number",
    "services-sent-ipv6": "number",
    "mcast-routes-received": "number",
    "mcast-routes-installed": "number",
    "mcast-routes-sent": "number",
    "l2-services-received": "number",
    "l2-services-installed": "number",
    "l2-services-sent": "number",
    "l2-routes-received": "number",
    "l2-routes-installed": "number",
    "l2-routes-sent": "number",
}


@register(OS.CISCO_IOSXE, "show sdwan omp peers detail")
class ShowSdwanOmpPeersDetailParser(
    BaseParser[ShowSdwanOmpPeersDetailResult, "ShowSdwanOmpPeersDetailResultWithNulls"]
):
    """Read omp peers detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpPeersDetailResult:
        """Parse omp peers detail records."""
        rows = read_rows(output, "sdwan omp peers detail")
        result = ShowSdwanOmpPeersDetailResult(tenants={})
        while rows:
            if rows[0].startswith("---"):
                read_row(rows, "-{3,}")
            tenant = read_field(rows, r"tenant-id(?:\s+:)?", r"\d+")
            peer = read_field(rows, r"peer(?:\s+:)?", IPV4_ADDRESS)
            entry = cast(OmpPeerDetail, read_properties(rows, _FIELDS, colon=True))
            insert(
                result["tenants"].setdefault(tenant, {}), peer, entry, f"peer {peer}"
            )
        if not result["tenants"]:
            raise ValueError("No OMP peers found")
        return result
