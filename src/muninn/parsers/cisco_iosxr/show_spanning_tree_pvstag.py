"""Parse IOS-XR show spanning-tree pvstag."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new
from muninn.parsers.cisco_iosxr._l2_lines import gateway_fields, l2_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_spanning_tree_pvstag import ResultWithNulls


class Gateway(TypedDict, total=False):
    """Per-VLAN gateway state on a subinterface."""

    preempt_delay: Required[str]
    sending: str
    until: str
    subinterface: Required[str]
    state: Required[str]
    max_age: int
    root_priority: int
    root_bridge: str
    cost: int
    bridge_priority: int
    bridge_id: str
    port_priority: int
    port_id: int
    hello_time: int
    active: str
    bpdus_sent: int
    topology_changes: int


class Result(TypedDict):
    """Access gateways by interface and VLAN."""

    interfaces: dict[InterfaceName, dict[VlanId, Gateway]]


def _gateway(lines: Lines) -> Gateway:
    delay = lines.require(
        r"Pre-empt delay is (.+?)(?:\. Sending (.+?)(?: until (\S+))?)?"
    )
    sub = lines.require(rf"Sub-interface:\s+({INTERFACE_NAME}) \((.+)\)")
    entry = Gateway(
        preempt_delay=delay[1],
        subinterface=canonical_interface_name(sub[1], os=OS.CISCO_IOSXR),
        state=sub[2],
    )
    gateway_fields(
        lines,
        entry,
        (
            ("Max Age:", "max_age", int),
            ("Root Priority:", "root_priority", int),
            ("Root Bridge:", "root_bridge", str),
            ("Cost:", "cost", int),
            ("Bridge Priority:", "bridge_priority", int),
            ("Bridge ID:", "bridge_id", str),
            ("Port Priority:", "port_priority", int),
            ("Port ID", "port_id", int),
            ("Hello Time:", "hello_time", int),
            ("Active:", "active", str),
            ("BPDUs sent:", "bpdus_sent", int),
            ("Topology Changes:", "topology_changes", int),
        ),
    )
    if delay[2]:
        entry["sending"] = delay[2]
    if delay[3]:
        entry["until"] = delay[3]
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show spanning-tree pvstag (?P<domain>\S+)",
    doc_template="show spanning-tree pvstag <domain>",
)
@register(
    OS.CISCO_IOSXR,
    r"show spanning-tree pvrstag (?P<domain>\S+)",
    doc_template="show spanning-tree pvrstag <domain>",
)
class ShowSpanningTreePvstagParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show spanning-tree pvstag."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read PVST and rapid PVST access gateway blocks."""
        lines = l2_lines(output)
        result = Result(interfaces={})
        while lines.line:
            header = lines.require(INTERFACE_NAME)
            name = canonical_interface_name(header[0], os=OS.CISCO_IOSXR)
            vlans = result["interfaces"].setdefault(name, {})
            if not lines.line.startswith("VLAN "):
                raise ValueError(lines.line or header[0])
            while vlan := lines.take(r"VLAN (\d+)"):
                check_new(vlans, vlan[1], vlan[0])
                vlans[vlan[1]] = _gateway(lines)
        if not result["interfaces"]:
            raise ValueError("Missing PVST access gateway")
        return result
