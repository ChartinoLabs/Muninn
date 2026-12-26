"""Parse IOS-XE QFP bridge-domain datapath output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, read_fields
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_bridge_domain_datapath import (  # noqa: E501
        QfpBridgeDomainDatapathResultWithNulls,
    )

DomainId = Annotated[str, SchemaDoc("Bridge domain ID.")]
GroupId = Annotated[str, SchemaDoc("Split-horizon group number.")]
Statistic = Annotated[str, SchemaDoc("Bridge domain statistic following Total.")]


class Replication(TypedDict, total=False):
    """Encoded replication depth and head pointer."""

    depth_encode: str
    head: str


class ReplicationTree(TypedDict, total=False):
    """Global and split-horizon replication trees."""

    global_replication: Replication
    split_horizon_groups: dict[GroupId, Replication]


class Traffic(TypedDict, total=False):
    """Packet and byte totals."""

    packets: int
    bytes: int


class BridgeDomain(TypedDict, total=False):
    """QFP L2BD configuration, replication, and statistics."""

    state_enabled: str
    aging_timeout_seconds: int
    aging_active_entry: str
    max_mac_limit: int
    unknown_mac_limit_flood: str
    mac_learn_enabled: str
    mac_learn_controlled: str
    unknown_unicast_olist: str
    otv_aed_enabled: str
    otv_enabled: str
    mcast_snooping_enabled: str
    feature: str
    sisf_snoop_protocols: list[str]
    mac_learned: int
    bdi_outer_vtag: str
    bdi_inner_vtag: str
    replication_tree: ReplicationTree
    statistics: dict[Statistic, Traffic]


class QfpBridgeDomainDatapathResult(TypedDict):
    """Bridge domains by ID."""

    bridge_domains: dict[DomainId, BridgeDomain]


_LABELS = {
    "State enabled": "state_enabled",
    "Aging timeout (sec)": "aging_timeout_seconds",
    "Aging active entry": "aging_active_entry",
    "Max mac limit": "max_mac_limit",
    "Unkwn mac limit flood": "unknown_mac_limit_flood",
    "mac_learn_enabled": "mac_learn_enabled",
    "mac_learn_controled": "mac_learn_controlled",
    "Unknown unicast olist": "unknown_unicast_olist",
    "otv_aed_enabled": "otv_aed_enabled",
    "otv_enabled": "otv_enabled",
    "mcast_snooping_enabled": "mcast_snooping_enabled",
    "Feature": "feature",
    "SISF snoop protocols": "sisf_snoop_protocols",
    "Mac learned": "mac_learned",
    "BDI outer vtag": "bdi_outer_vtag",
    "BDI inner vtag": "bdi_inner_vtag",
}

_TREE = r"\s*:\s*depth encode ([^,]+),\s*\(head ([^)]+)\)"


def _replication(depth: str, head: str) -> Replication:
    entry = Replication()
    if has_value(depth):
        entry["depth_encode"] = depth
    if has_value(head):
        entry["head"] = head
    return entry


def _tree(lines: Lines) -> ReplicationTree:
    tree = ReplicationTree()
    if row := lines.take("Global replication" + _TREE):
        tree["global_replication"] = _replication(row[1], row[2])
    while row := lines.take(r"Split-horizon-group (\d+)" + _TREE):
        group = _replication(row[2], row[3])
        add(tree.setdefault("split_horizon_groups", {}), row[1], group, row[0])
    if not tree:
        raise ValueError(f"Missing replication data before {lines.next_line}")
    return tree


def _domain(lines: Lines) -> BridgeDomain:
    rows = []
    while row := lines.take(r"(?!Replication tree info:).+:.+"):
        rows.append(row[0])
    fields = read_fields(
        rows,
        _LABELS,
        {"aging_timeout_seconds", "max_mac_limit", "mac_learned"},
        strict=True,
    )
    protocols = fields.pop("sisf_snoop_protocols", None)
    domain = cast(BridgeDomain, fields)
    if protocols:
        domain["sisf_snoop_protocols"] = re.split(r",\s*", str(protocols))
    if lines.take("Replication tree info:"):
        domain["replication_tree"] = _tree(lines)
    if lines.take("Bridge Domain statistics"):
        stats: dict[str, Traffic] = {}
        while row := lines.take(
            rf"Total (.+?)\s+pkts\s*:\s*({NUMBER})\s+bytes:\s*({NUMBER})"
        ):
            add(
                stats, row[1], Traffic(**counters(packets=row[2], bytes=row[3])), row[0]
            )
        if not stats:
            raise ValueError(f"Missing statistics before {lines.next_line}")
        domain["statistics"] = stats
    return domain


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature bridge-domain datapath "
    r"(?P<bd_id>\d+)",
    doc_template="show platform hardware qfp active feature bridge-domain datapath "
    "<bd-id>",
)
class ShowQfpBridgeDomainDatapathParser(
    BaseParser[QfpBridgeDomainDatapathResult, "QfpBridgeDomainDatapathResultWithNulls"]
):
    """Parse QFP bridge-domain datapath output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> QfpBridgeDomainDatapathResult:
        """Read the CLI output."""
        lines = Lines(
            output,
            r"show platform hardware qfp active feature bridge-domain datapath \d+",
        )
        lines.expect("QFP L2BD Bridge Domain information")
        identifier = lines.expect(r"BD id\s*:\s*(\d+)")
        domain = _domain(lines)
        lines.finish()
        if not domain:
            raise ValueError("Missing bridge domain information")
        return {"bridge_domains": {identifier[1]: domain}}
