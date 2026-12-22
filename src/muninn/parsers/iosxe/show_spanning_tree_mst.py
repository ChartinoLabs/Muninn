"""Parse IOS-XE MST region and instance summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_spanning_tree import InterfaceEntry, parse_interfaces
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_mst import (
        ShowSpanningTreeMstResultWithNulls,
    )

MstInstanceNumber = Annotated[str, SchemaDoc("MST instance number.")]


class MstInstance(TypedDict):
    """One MST instance, including CIST-only regional fields."""

    mapped_vlans: list[str]
    bridge_address: str
    bridge_priority: int
    root_address: str
    root_priority: int
    root_port: NotRequired[str]
    root_cost: NotRequired[int]
    regional_root_address: NotRequired[str]
    regional_root_priority: NotRequired[int]
    internal_cost: NotRequired[int]
    remaining_hops: NotRequired[int]
    max_hops: NotRequired[int]
    interfaces: NotRequired[dict[InterfaceName, InterfaceEntry]]


class ShowSpanningTreeMstResult(TypedDict):
    """Instances keyed by decimal instance number."""

    instances: dict[MstInstanceNumber, MstInstance]


def _instance(ranges: str, body: str) -> MstInstance:
    ids = {
        kind: (address, int(priority))
        for kind, address, priority in re.findall(
            r"(?m)^(Bridge|Root|Regional Root)\s+address\s+(\S+)\s+priority\s+(\d+)",
            body,
        )
    }
    bridge, priority = ids["Bridge"]
    root, root_priority = (
        ids["Bridge"] if re.search(r"(?m)^Root\s+this switch", body) else ids["Root"]
    )
    entry = MstInstance(
        mapped_vlans=[] if ranges == "none" else ranges.split(","),
        bridge_address=bridge,
        bridge_priority=priority,
        root_address=root,
        root_priority=root_priority,
    )
    interfaces = parse_interfaces(body.splitlines())
    if interfaces or re.search(r"(?m)^\s*Interface\s+Role\s+Sts", body):
        entry["interfaces"] = interfaces
    if "Regional Root" in ids:
        entry["regional_root_address"], entry["regional_root_priority"] = ids[
            "Regional Root"
        ]
    if path := re.search(r"port\s+(\S+)\s+(?:path )?cost\s+(\d+)", body):
        entry["root_port"] = canonical_interface_name(path[1], os=OS.CISCO_IOSXE)
        entry["root_cost"] = int(path[2])
    if cost := re.search(r"internal cost\s+(\d+)", body):
        entry["internal_cost"] = int(cost[1])
    if hops := re.search(r"rem hops\s+(\d+)", body):
        entry["remaining_hops"] = int(hops[1])
    if maximum := re.search(r"max hops\s+(\d+)", body):
        entry["max_hops"] = int(maximum[1])
    return entry


@register(OS.CISCO_IOSXE, "show spanning-tree mst")
@register(OS.CISCO_IOSXE, r"show spanning-tree mst (?P<instance>\d+)")
class ShowSpanningTreeMstParser(
    BaseParser[ShowSpanningTreeMstResult, "ShowSpanningTreeMstResultWithNulls"]
):
    """Parse all MST instances or a single selected tree."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeMstResult:
        """Retain compact ranges including the default CIST mapping."""
        instances: dict[str, MstInstance] = {}
        for block in re.split(r"(?m)^#+\s+MST", output)[1:]:
            if header := re.match(
                r"(\d+)\s+vlans mapped:\s+([\d,-]+|none)(?:\s*\n[ \t]+[\d,-]+)*", block
            ):
                ranges = "".join(header[0].partition(":")[2].split())
                instances[header[1]] = _instance(ranges, block[header.end() :])
        if not instances:
            msg = "Missing MST instances"
            raise ValueError(msg)
        return {"instances": instances}
