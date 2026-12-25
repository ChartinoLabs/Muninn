"""Parse NX-OS 'show spanning-tree detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.parsers.nxos._fields import interface_name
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
    from muninn.nulls.nxos.show_spanning_tree_detail import (
        ShowSpanningTreeDetailResultWithNulls,
    )


class StpTimes(TypedDict, total=False):
    """Spanning-tree time parameters."""

    hold: int
    topology_change: int
    notification: int
    hello: int
    max_age: int
    forward_delay: int


class StpTimers(TypedDict, total=False):
    """Instance timer values."""

    hello: int
    topology_change: int
    notification: int


class PortTimers(TypedDict, total=False):
    """Port timer values."""

    message_age: int
    forward_delay: int
    hold: int


class PortBpdu(TypedDict, total=False):
    """BPDU counters."""

    sent: int
    received: int


class PortEntry(TypedDict, total=False):
    """Status, designated information, and BPDU counts for one port."""

    port_num: int
    annotation: str
    status: str
    extra_status: str
    port_path_cost: int
    port_priority: int
    port_identifier: str
    designated_root_priority: int
    designated_root_address: str
    designated_bridge_priority: int
    designated_bridge_address: str
    designated_port_id: str
    designated_path_cost: int
    topology_change: str
    timers: PortTimers
    forwarding_transitions: int
    port_type: str
    link_type: str
    link_type_extras: list[str]
    peer: str
    pvst_simulation: str
    root_guard: str
    bpdu: PortBpdu


class InstanceEntry(TypedDict, total=False):
    """Bridge and topology details for one VLAN or MST instance."""

    protocol: str
    bridge_priority: int
    sys_id_ext: int
    bridge_address: str
    hello_time: int
    fex_hello_time: int
    max_age: int
    forward_delay: int
    is_root: bool
    topology_change_flag: bool | str
    topology_detected_flag: bool | str
    topology_changes: int
    last_change: str
    topology_change_from: str
    times: StpTimes
    timers: StpTimers
    ports: dict[InterfaceName, PortEntry]


class ShowSpanningTreeDetailResult(TypedDict):
    """Spanning-tree details grouped by instance."""

    instances: dict[InstanceName, InstanceEntry]


_HEADER = re.compile(
    r"((?:MST|VLAN)\d+) is executing the (?P<protocol>\S+) compatible "
    r"Spanning Tree protocol"
)
_PORT = re.compile(
    rf"Port (?P<number>\S+) \((?P<port>{INTERFACE_NAME})"
    r"(?:, (?P<annotation>[^)]+))?\) of (?P<tree>(?:VLAN|MST)\d+) is (?P<status>.+)"
)
_INSTANCE_FIELDS = (
    (
        "",
        r"Bridge Identifier has priority (?P<bridge_priority>\S+), "
        r"sysid (?P<sys_id_ext>\S+), address (?P<bridge_address>\S+)",
    ),
    (
        "",
        r"Configured hello time (?P<hello_time>\S+), "
        r"(?:fex hello time (?P<fex_hello_time>\S+), )?"
        r"max age (?P<max_age>\S+), forward delay (?P<forward_delay>\S+)",
    ),
    (
        "",
        r"Number of topology changes (?P<topology_changes>\S+) "
        r"last change occurred (?P<last_change>\S+) ago",
    ),
    (
        "timers",
        r"Timers: hello (?P<hello>\S+), topology change (?P<topology_change>\S+), "
        r"notification (?P<notification>\S+)",
    ),
)
_TIMES = (
    (
        "",
        r"Times:\s+hold (?P<hold>\S+), topology change (?P<topology_change>\S+), "
        r"notification (?P<notification>\S+)",
    ),
    (
        "",
        r"hello (?P<hello>\S+), max age (?P<max_age>\S+), "
        r"forward delay (?P<forward_delay>\S+)",
    ),
)
_PORT_FIELDS = (
    (
        "",
        r"Port path cost (?P<port_path_cost>\S+), "
        r"Port priority (?P<port_priority>\S+), "
        r"Port Identifier (?P<port_identifier>\S+?)\.?",
    ),
    (
        "",
        r"Designated root has priority (?P<designated_root_priority>\S+), "
        r"address (?P<designated_root_address>\S+)",
    ),
    (
        "",
        r"Designated bridge has priority (?P<designated_bridge_priority>\S+), "
        r"address (?P<designated_bridge_address>\S+)",
    ),
    (
        "",
        r"Designated port id is (?P<designated_port_id>\S+), "
        r"designated path cost (?P<designated_path_cost>\S+)"
        r"(?:, Topology change is (?P<topology_change>.+))?",
    ),
    (
        "timers",
        r"Timers: message age (?P<message_age>\S+), "
        r"forward delay (?P<forward_delay>\S+), hold (?P<hold>\S+)",
    ),
    ("", r"Number of transitions to forwarding state: (?P<forwarding_transitions>\S+)"),
    ("", r"The port type is (?P<port_type>.+)"),
    ("", r"PVST Simulation is (?P<pvst_simulation>.+)"),
    ("", r"Root guard is (?P<root_guard>.+)"),
    ("bpdu", r"BPDU: sent (?P<sent>\S+), received (?P<received>\S+)"),
)


def _instance(data: Fields, line: str) -> None:
    if line == "We are the root of the spanning tree":
        insert(data, "is_root", True, line)
    elif match := re.fullmatch(r"Topology change flag (.+), detected flag (.+)", line):
        for key, flag in zip(
            ("topology_change_flag", "topology_detected_flag"),
            match.groups(),
            strict=True,
        ):
            # "not set" explicitly reports a cleared flag here.
            if flag in {"set", "not set"}:
                insert(data, key, flag == "set", line)
            elif not placeholder(flag):
                insert(data, key, flag, line)
    elif line.startswith("from "):
        if not placeholder(line[5:]):
            insert(data, "topology_change_from", interface_name(line[5:], line), line)
    elif line.startswith(("Times:", "hello ")):
        read_fields(cast(Fields, data.setdefault("times", {})), line, StpTimes, _TIMES)
    else:
        read_fields(data, line, InstanceEntry, _INSTANCE_FIELDS)


def _port(data: Fields, line: str) -> None:
    if not line.startswith("Link type is "):
        read_fields(data, line, PortEntry, _PORT_FIELDS)
        return
    link, *extras = line.removeprefix("Link type is ").split(", ")
    if not placeholder(link):
        insert(data, "link_type", link, line)
    if extras and extras[-1].startswith("Peer is "):
        peer = extras.pop().removeprefix("Peer is ")
        if not placeholder(peer):
            insert(data, "peer", peer, line)
    if extras:
        insert(data, "link_type_extras", extras, line)


@register(OS.CISCO_NXOS, "show spanning-tree detail")
class ShowSpanningTreeDetailParser(
    BaseParser[ShowSpanningTreeDetailResult, "ShowSpanningTreeDetailResultWithNulls"]
):
    """Parse 'show spanning-tree detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeDetailResult:
        """Read the CLI output."""
        trees = instances(
            output, r"sh(?:ow)? spanning-tree detail", _HEADER, _PORT, _instance, _port
        )
        return {"instances": cast(dict[str, InstanceEntry], trees)}
