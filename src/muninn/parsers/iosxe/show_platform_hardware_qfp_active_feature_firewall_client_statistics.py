"""Parse IOS-XE QFP firewall client statistics output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_fields, read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_firewall_client_statistics import (  # noqa: E501
        QfpFirewallClientStatisticsResultWithNulls,
    )

PoolName = Annotated[str, SchemaDoc("Name preceding pool in the section header.")]
ErrorName = Annotated[str, SchemaDoc("Firewall error description.")]


class Pool(TypedDict, total=False):
    """Allocation statistics for a firewall pool."""

    number_of_entries: int
    entry_limit: int
    size: int
    number_of_additions: int


class VrfObjects(TypedDict, total=False):
    """VRF object counts."""

    parameter_map_count: int
    parameter_map_binding_count: int
    stats: int
    drop_stats: int


class ZoneObjects(TypedDict, total=False):
    """Zone object counts."""

    parameter_map_count: int
    parameter_map_binding_count: int


class QfpFirewallClientStatisticsResult(TypedDict, total=False):
    """Client object and pool statistics, tenancy settings, and errors."""

    zone_pair_table_entry_count: int
    filler_block_count: int
    action_block_count: int
    l7_params_block_count: int
    statistics_table_count: int
    statistics_block_count: int
    class_name_table_entry_count: int
    vrf_interfaces_with_zone: int
    zoned_interfaces: int
    zones: int
    zone_pairs_with_policy: int
    avc_policies: int
    inspect_parameter_map_count: int
    multi_tenancy: str
    pending_multi_tenancy: str
    vrf_related_objects: VrfObjects
    zone_related_objects: ZoneObjects
    pools: dict[PoolName, Pool]
    errors: dict[ErrorName, int]


_LABELS = {
    "Zonepair table entry count": "zone_pair_table_entry_count",
    "Filler block count": "filler_block_count",
    "Action block count": "action_block_count",
    "L7 params block count": "l7_params_block_count",
    "Statistics table count": "statistics_table_count",
    "Statistics block count": "statistics_block_count",
    "Class name table entry count": "class_name_table_entry_count",
    "Number of vrf interfaces with zone": "vrf_interfaces_with_zone",
    "Number of zoned interfaces": "zoned_interfaces",
    "Number of zones": "zones",
    "Number of zone pairs with policy": "zone_pairs_with_policy",
    "Number of AVC policy": "avc_policies",
    "Inspect parameter map count": "inspect_parameter_map_count",
    "Multi-tenancy": "multi_tenancy",
    "Pending Multi-tenancy": "pending_multi_tenancy",
}
_NUMBERS = set(_LABELS.values()) - {"multi_tenancy", "pending_multi_tenancy"}
_VRF = {
    "VRF-ParameterMap count": "parameter_map_count",
    "VRF-ParameterMap Binding count": "parameter_map_binding_count",
    "VRF stats": "stats",
    "VRF drop stats": "drop_stats",
}
_ZONE = {
    "Zone-ParameterMap count": "parameter_map_count",
    "Zone-ParameterMap Binding count": "parameter_map_binding_count",
}
_POOL = {
    "number of entries": "number_of_entries",
    "entry limit": "entry_limit",
    "size": "size",
    "number of additions": "number_of_additions",
}


def _rows(lines: Lines) -> list[str]:
    rows = []
    while lines.rows and not lines.next_line.endswith(":"):
        rows.append(lines.rows.popleft())
    return rows


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature firewall client statistics",
)
class ShowQfpFirewallClientStatisticsParser(
    BaseParser[
        QfpFirewallClientStatisticsResult, "QfpFirewallClientStatisticsResultWithNulls"
    ]
):
    """Parse QFP firewall client statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpFirewallClientStatisticsResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        fields = read_fields(_rows(lines), _LABELS, _NUMBERS, strict=True)
        result = cast(QfpFirewallClientStatisticsResult, fields)
        if lines.take("VRF related objects:"):
            result["vrf_related_objects"] = cast(
                VrfObjects, counter_fields(_rows(lines), _VRF)
            )
        if lines.take("Zone related objects:"):
            result["zone_related_objects"] = cast(
                ZoneObjects, counter_fields(_rows(lines), _ZONE)
            )
        while heading := lines.take(r"(.+) pool:"):
            pool = cast(Pool, counter_fields(_rows(lines), _POOL))
            add(result.setdefault("pools", {}), heading[1], pool, heading[0])
        if lines.take("Errors:"):
            rows = _rows(lines)
            labels = (row.partition(":")[0] for row in rows)
            errors = {label: label for label in labels}
            result["errors"] = counter_fields(rows, errors)
        lines.finish()
        if not result:
            raise ValueError("Missing firewall client statistics")
        return result
