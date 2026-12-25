"""Parse IOS-XE 'show spanning-tree interface <interface> detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import (
    BpduCounts,
    data_lines,
    detail_fields,
)
from muninn.parsers.iosxe.show_spanning_tree_detail import (
    _PORT_HEADER_RE,
    InstanceName,
    _parse_status,
    _split_port_blocks,
)
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_interface_detail import (
        ShowSpanningTreeInterfaceDetailResultWithNulls,
    )


class PortTimers(TypedDict, total=False):
    """Per-port spanning-tree timers."""

    message_age: int
    forward_delay: int
    hold: int


class PortEntry(TypedDict, total=False):
    """State and optional details of the selected port."""

    name: Required[str]
    port_num: Required[int]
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
    timers: PortTimers
    forwarding_transitions: int
    link_type: str
    link_type_extras: list[str]
    portfast_mode: str
    loop_guard: str
    root_guard: str
    bpdu_guard: str
    bpdu_filter: str
    bpdu: BpduCounts


def _fields(line: str) -> dict:
    if m := re.fullmatch(
        r"Port path cost (\S+), Port priority (\S+), Port Identifier (\S+?)\.?", line
    ):
        return detail_fields(
            line, {"port_identifier": m[3]}, port_path_cost=m[1], port_priority=m[2]
        )
    if m := re.fullmatch(
        r"Designated (root|bridge) has priority (\S+), address (\S+)", line
    ):
        return detail_fields(
            line,
            {f"designated_{m[1]}_address": m[3]},
            **{f"designated_{m[1]}_priority": m[2]},
        )
    if m := re.fullmatch(
        r"Designated port id is (\S+), designated path cost (\S+)", line
    ):
        return detail_fields(
            line, {"designated_port_id": m[1]}, designated_path_cost=m[2]
        )
    if m := re.fullmatch(
        r"Timers: message age (\S+), forward delay (\S+), hold (\S+)", line
    ):
        return {
            "timers": detail_fields(
                line, message_age=m[1], forward_delay=m[2], hold=m[3]
            )
        }
    if m := re.fullmatch(r"Number of transitions to forwarding state: (\S+)", line):
        return detail_fields(line, forwarding_transitions=m[1])
    if m := re.fullmatch(r"BPDU: sent (\S+), received (\S+)", line):
        return {"bpdu": detail_fields(line, sent=m[1], received=m[2])}
    return _settings(line)


def _settings(line: str) -> dict:
    if m := re.fullmatch(
        r"(Loop guard|Root guard|Bpdu guard|Bpdu filter) is (\S+)(?: on the port)?",
        line,
    ):
        return detail_fields(line, {m[1].lower().replace(" ", "_"): m[2]})
    if m := re.fullmatch(r"Link type is (\S+) by default(?:, (.+))?", line):
        fields = detail_fields(line, {"link_type": m[1]})
        if m[2]:
            fields["link_type_extras"] = m[2].split(", ")
        return fields
    if line == "The port is in the portfast mode":
        return {"portfast_mode": "portfast"}
    raise ValueError(f"Invalid port detail: {line}")


def _port(block: list[str]) -> tuple[str, PortEntry]:
    header = _PORT_HEADER_RE.fullmatch(block[0])
    if not header:
        raise ValueError(f"Invalid port: {block[0]}")
    status, extra = _parse_status(header["status"])
    entry = detail_fields(
        block[0],
        {"status": status, "extra_status": extra or ""},
        port_num=header["port_num"],
    )
    entry["name"] = canonical_interface_name(header["port_name"], os=OS.CISCO_IOSXE)
    for line in block[1:]:
        fields = _fields(" ".join(line.split()))
        if fields.keys() & entry.keys():
            raise ValueError(f"Repeated port detail: {line}")
        entry.update(fields)
    return header["instance"], cast(PortEntry, entry)


class ShowSpanningTreeInterfaceDetailResult(TypedDict):
    """Parsed 'show spanning-tree interface <interface> detail' output."""

    instances: dict[InstanceName, dict[InterfaceName, PortEntry]]


@register(
    OS.CISCO_IOSXE,
    rf"show spanning-tree interface (?P<interface>{INTERFACE_ARGUMENT}) detail",
    doc_template="show spanning-tree interface <interface> detail",
)
class ShowSpanningTreeInterfaceDetailParser(
    BaseParser[
        ShowSpanningTreeInterfaceDetailResult,
        "ShowSpanningTreeInterfaceDetailResultWithNulls",
    ]
):
    """Parse 'show spanning-tree interface <interface> detail' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeInterfaceDetailResult:
        """Group the selected port by its VLAN or MST instance."""
        instances: dict[str, dict[str, PortEntry]] = {}
        preamble, blocks = _split_port_blocks(data_lines(output))
        if preamble:
            raise ValueError(f"Expected spanning-tree port: {preamble[0]}")
        for block in blocks:
            instance, port = _port(block)
            ports = instances.setdefault(instance, {})
            if port["name"] in ports:
                raise ValueError(f"Duplicate port: {block[0]}")
            ports[port["name"]] = port
        if not instances:
            raise ValueError("Missing spanning-tree port details")
        return {"instances": instances}
