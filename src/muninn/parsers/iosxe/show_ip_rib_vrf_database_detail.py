"""Parse IOS-XE show ip rib vrf database detail output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_rib_vrf_database_detail import (
        ShowIpRibVrfDatabaseDetailResultWithNulls,
    )


class Gateway(TypedDict):
    """Gateway of last resort and its network."""

    address: str
    network: str


class Table(TypedDict):
    """RIB forwarding, route limits, and default path state."""

    table_id: str
    table_type: str
    forwarding_mode: str
    cef_forwarding: str
    route_count: NotRequired[int]
    routes_added: NotRequired[int]
    routes_removed: NotRequired[int]
    route_limit: NotRequired[int]
    route_warn_limit: NotRequired[int]
    route_threshold: NotRequired[int]
    route_threshold_percent: NotRequired[int]
    route_count_total: NotRequired[int]
    route_mid_trap_reset: NotRequired[str]
    route_max_trap_reset: NotRequired[str]
    supernet_mask_count: NotRequired[int]
    gateway_of_last_resort: NotRequired[Gateway]
    existing_networks: NotRequired[list[str]]
    state: NotRequired[str]
    replicated_recursion_policy: NotRequired[str]
    last_default_path_event: NotRequired[str]
    default_path_change: NotRequired[bool]
    route_owner_queues_with_elements: NotRequired[list[str]]


class ShowIpRibVrfDatabaseDetailResult(TypedDict):
    """RIB tables by printed VRF name."""

    vrfs: dict[VrfName, Table]


def _limits(lines: Lines, table: Table) -> None:
    for label in (
        "Route count",
        "Routes added",
        "Routes removed",
        "Route limit",
        "Route warn limit",
        "Route threshold",
        "Route threshold percent",
        "Route count total",
    ):
        if (count := lines.number(label + r": (.+)")) is not None:
            cast(dict, table)[label.lower().replace(" ", "_")] = count
    if mid := lines.value(r"Route mid trap reset is (.+)"):
        table["route_mid_trap_reset"] = mid
    if maximum := lines.value(r"Route max trap reset is (.+)"):
        table["route_max_trap_reset"] = maximum
    if (count := lines.number(r"Supernet mask count: (.+)")) is not None:
        table["supernet_mask_count"] = count


def _table(lines: Lines) -> Table:
    table = Table(
        table_id=lines.expect(r"Table ID: (\S+)")[1],
        table_type=lines.expect(r"Table is (.+)")[1],
        forwarding_mode=lines.expect(r"Forwarding mode: (.+)")[1],
        cef_forwarding=lines.expect(r"CEF forwarding is (.+)")[1],
    )
    _limits(lines, table)
    if gateway := lines.take(
        rf"Gateway of last resort is ({IPV4_ADDRESS}) to network ({IPV4_ADDRESS})"
    ):
        table["gateway_of_last_resort"] = Gateway(
            address=gateway[1], network=gateway[2]
        )
    while network := lines.take(r"Network (\S+) exists"):
        table.setdefault("existing_networks", []).append(network[1])
    if state := lines.value(r"State: (.+)"):
        table["state"] = state
    if policy := lines.value(r"Replicated recursion policy: (.+)"):
        table["replicated_recursion_policy"] = policy
    if event := lines.value(r"Last default path event (\S+)"):
        table["last_default_path_event"] = event
    if change := lines.take(r"Default path change is (TRUE|FALSE)"):
        table["default_path_change"] = change[1] == "TRUE"
    while queue := lines.take(r"(\S+) route ownerQ has elements"):
        table.setdefault("route_owner_queues_with_elements", []).append(queue[1])
    lines.finish()
    return table


@register(
    OS.CISCO_IOSXE,
    r"show ip rib vrf (?P<vrf>[^\s|]+) database detail",
    doc_template="show ip rib vrf <vrf> database detail",
)
class ShowIpRibVrfDatabaseDetailParser(
    BaseParser[
        ShowIpRibVrfDatabaseDetailResult, "ShowIpRibVrfDatabaseDetailResultWithNulls"
    ]
):
    """Read routing database reports by VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRibVrfDatabaseDetailResult:
        """Parse show ip rib vrf database detail output."""
        vrfs: dict[str, Table] = {}
        for header, rows in blocks(cli_lines(output), r"RIB table name: (\S+)"):
            add(vrfs, header[1], _table(Lines("\n".join(rows))), header[0])
        if not vrfs:
            raise ValueError("Missing RIB table")
        return ShowIpRibVrfDatabaseDetailResult(vrfs=vrfs)
