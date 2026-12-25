"""Parse NX-OS 'show spanning-tree mst detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._spanning_tree import (
    Fields,
    InstanceName,
    instances,
    read_fields,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_spanning_tree_mst_detail import (
        ShowSpanningTreeMstDetailResultWithNulls,
    )


class OperationalTimes(TypedDict, total=False):
    """Operational timer settings."""

    hello_time: int
    forward_delay: int
    max_age: int
    tx_hold_count: int


class ConfiguredTimes(TypedDict, total=False):
    """Configured timer settings."""

    hello_time: int
    forward_delay: int
    max_age: int
    max_hops: int


class DesignatedRoot(TypedDict, total=False):
    """Designated root or regional root."""

    address: str
    priority: int
    cost: int


class DesignatedBridge(TypedDict, total=False):
    """Designated bridge and port."""

    address: str
    priority: int
    port_id: str


class PortTimers(TypedDict, total=False):
    """Message expiration, delay, and transition count."""

    message_expires_in_seconds: int
    forward_delay: int
    forward_transitions: int


class BpduCounts(TypedDict, total=False):
    """BPDU or MRecord counters."""

    sent: int
    received: int


class MstPort(TypedDict, total=False):
    """MST port information."""

    status: str
    extra_status: str
    port_id: str
    priority: int
    cost: int
    designated_root: DesignatedRoot
    designated_regional_root: DesignatedRoot
    designated_bridge: DesignatedBridge
    timers: PortTimers
    bpdus: BpduCounts
    mrecords: BpduCounts


class MstInstance(TypedDict, total=False):
    """VLAN mapping, bridge parameters, and ports."""

    mapped_vlans: list[str]
    bridge_address: str
    bridge_priority: int
    base_priority: int
    sysid: int
    root: str
    regional_root: str
    operational: OperationalTimes
    configured: ConfiguredTimes
    ports: dict[InterfaceName, MstPort]


class ShowSpanningTreeMstDetailResult(TypedDict):
    """MST details by instance."""

    instances: dict[InstanceName, MstInstance]


_HEADER = re.compile(r"##### (MST\d+)\s+vlans mapped:\s+(?P<mapped_vlans>\S+)")
_PORT = re.compile(rf"(?P<port>{INTERFACE_NAME}) of (?P<tree>MST\d+) is (?P<status>.+)")
_TIMES = (
    r"\s+hello time (?P<hello_time>\S+)\s*, forward delay (?P<forward_delay>\S+), "
    r"max age (?P<max_age>\S+), "
)
_INSTANCE_FIELDS = (
    (
        "",
        r"Bridge\s+address (?P<bridge_address>\S+)\s+"
        r"priority\s+(?P<bridge_priority>\S+) "
        r"\((?P<base_priority>\S+) sysid (?P<sysid>\S+)\)",
    ),
    ("", r"Root\s+(?P<root>.+)"),
    ("", r"Regional Root\s+(?P<regional_root>.+)"),
    ("operational", "Operational" + _TIMES + r"txholdcount\s+(?P<tx_hold_count>\S+)"),
    ("configured", "Configured" + _TIMES + r"max hops\s+(?P<max_hops>\S+)"),
)
_ADDRESS = r"\s+address (?P<address>\S+)\s+priority\s+(?P<priority>\S+)\s+"
_COST = r"cost\s+(?P<cost>\S+)"
_COUNTS = r" sent (?P<sent>\S+), received (?P<received>\S+)"
_PORT_FIELDS = (
    (
        "",
        r"Port info\s+port id\s+(?P<port_id>\S+)\s+priority\s+(?P<priority>\S+)\s+"
        + _COST,
    ),
    ("designated_root", "Designated root" + _ADDRESS + _COST),
    ("designated_regional_root", r"Design\. regional root" + _ADDRESS + _COST),
    ("designated_bridge", "Designated bridge" + _ADDRESS + r"port id (?P<port_id>\S+)"),
    (
        "timers",
        r"Timers: message expires in (?P<message_expires_in_seconds>\S+) sec, "
        r"forward delay (?P<forward_delay>\S+), "
        r"forward transitions (?P<forward_transitions>\S+)",
    ),
    ("bpdus", "Bpdus" + _COUNTS),
    ("mrecords", r"Bpdus \(MRecords\)" + _COUNTS),
)


def _instance(data: Fields, line: str) -> None:
    read_fields(data, line, MstInstance, _INSTANCE_FIELDS)


def _port(data: Fields, line: str) -> None:
    read_fields(data, line, MstPort, _PORT_FIELDS)


@register(OS.CISCO_NXOS, "show spanning-tree mst detail")
class ShowSpanningTreeMstDetailParser(
    BaseParser[
        ShowSpanningTreeMstDetailResult, "ShowSpanningTreeMstDetailResultWithNulls"
    ]
):
    """Parse 'show spanning-tree mst detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeMstDetailResult:
        """Read the CLI output."""
        trees = instances(
            output, "show spanning-tree mst detail", _HEADER, _PORT, _instance, _port
        )
        for tree in trees.values():
            if "mapped_vlans" in tree:
                tree["mapped_vlans"] = str(tree["mapped_vlans"]).split(",")
        return {"instances": cast(dict[str, MstInstance], trees)}
