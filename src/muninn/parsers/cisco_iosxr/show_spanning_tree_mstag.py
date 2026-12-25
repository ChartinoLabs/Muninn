"""Parse IOS-XR show spanning-tree mstag."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new
from muninn.parsers.cisco_iosxr._l2_lines import gateway_fields, l2_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_spanning_tree_mst import MstInstanceNumber

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_spanning_tree_mstag import ResultWithNulls


class Instance(TypedDict, total=False):
    """VLAN assignment and bridge priorities for one MSTI."""

    name: str
    vlan_ids: Required[list[str]]
    role: str
    bridge_priority: int
    port_priority: int
    cost: int
    root_bridge: str
    root_priority: int
    topology_changes: int


class Interface(TypedDict, total=False):
    """MST access gateway on one interface."""

    preempt_delay: Required[str]
    name: str
    revision: int
    max_age: int
    provider_bridge: str
    bridge_id: str
    port_id: int
    external_cost: int
    hello_time: int
    active: str
    bpdus_sent: int
    instances: dict[MstInstanceNumber, Instance]


class Result(TypedDict):
    """Access gateways by interface."""

    interfaces: dict[InterfaceName, Interface]


def _instance(lines: Lines, name: str | None) -> Instance:
    vlans = lines.require(r"VLAN IDs:\s+([\d, -]+)")[1]
    while continuation := lines.take(r"[\d, -]+"):
        vlans += continuation[0]
    vlans = vlans.replace(" ", "")
    if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", vlans):
        raise ValueError(vlans)
    entry = Instance(
        vlan_ids=vlans.split(","),
    )
    gateway_fields(
        lines,
        entry,
        (
            ("Role:", "role", str),
            ("Bridge Priority:", "bridge_priority", int),
            ("Port Priority:", "port_priority", int),
            ("Cost:", "cost", int),
            ("Root Bridge:", "root_bridge", str),
            ("Root Priority:", "root_priority", int),
            ("Topology Changes:", "topology_changes", int),
        ),
    )
    if name:
        entry["name"] = name
    return entry


def _interface(lines: Lines) -> Interface:
    entry = Interface(
        preempt_delay=lines.require(r"Pre-?empt delay is (.+?)\.?")[1],
    )
    gateway_fields(
        lines,
        entry,
        (
            ("Name:", "name", str),
            ("Revision:", "revision", int),
            ("Max Age:", "max_age", int),
            ("Provider Bridge:", "provider_bridge", str),
            ("Bridge ID:", "bridge_id", str),
            ("Port ID:", "port_id", int),
            ("External Cost:", "external_cost", int),
            ("Hello Time:", "hello_time", int),
            ("Active:", "active", str),
            ("BPDUs sent:", "bpdus_sent", int),
        ),
    )
    while header := lines.take(r"MSTI (\d+)(?: \((\S+)\):)?"):
        instances = entry.setdefault("instances", {})
        check_new(instances, header[1], header[0])
        instances[header[1]] = _instance(lines, header[2])
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show spanning-tree mstag (?P<domain>\S+)",
    doc_template="show spanning-tree mstag <domain>",
)
class ShowSpanningTreeMstagParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show spanning-tree mstag."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read the MST instances under each interface."""
        lines = l2_lines(output)
        result = Result(interfaces={})
        while lines.line:
            header = lines.require(INTERFACE_NAME)
            name = canonical_interface_name(header[0], os=OS.CISCO_IOSXR)
            check_new(result["interfaces"], name, header[0])
            result["interfaces"][name] = _interface(lines)
        if not result["interfaces"]:
            raise ValueError("Missing MST access gateway")
        return result
