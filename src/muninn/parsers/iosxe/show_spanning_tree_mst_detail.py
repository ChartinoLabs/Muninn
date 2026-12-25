"""Parse IOS-XE 'show spanning-tree mst detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import (
    BpduCounts,
    detail_fields,
    reported,
    vlan_lines,
)
from muninn.parsers.iosxe.show_spanning_tree_mst import MstInstanceNumber
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_mst_detail import (
        ShowSpanningTreeMstDetailResultWithNulls,
    )


_INSTANCE = re.compile(r"#+\s+MST(\d+)\s+vlans mapped:\s+(\S+)")
_PORT = re.compile(rf"({INTERFACE_NAME}) of MST(\d+) is (.+)")
_ID = re.compile(r"(Bridge|Root) address (\S+) priority (\S+) \((\S+) sysid (\S+)\)")
_LOCAL = re.compile(r"Root this switch for (?:the )?(\S+)")
_PATH = re.compile(r"port (\S+) cost (\S+) rem hops (\S+)")
_TIMES = re.compile(
    r"(Operational|Configured) hello time (\S+), forward delay (\S+), "
    r"max age (\S+), (txholdcount|max hops) (\S+)"
)
_PORT_INFO = re.compile(r"Port info port id (\S+) priority (\S+) cost (\S+)")
_DESIGNATED = re.compile(
    r"(Designated root|Design\. regional root) address (\S+) priority (\S+) cost (\S+)"
)
_BRIDGE = re.compile(r"Designated bridge address (\S+) priority (\S+) port id (\S+)")
_TIMERS = re.compile(
    r"Timers: message expires in (\S+) sec, "
    r"forward delay (\S+), forward transitions (\S+)"
)
_BPDU = re.compile(r"Bpdus(?: \((MRecords)\))? sent (\S+), received (\S+)")


class MstTimes(TypedDict, total=False):
    """Operational or configured timer settings."""

    hello_time: int
    forward_delay: int
    max_age: int
    tx_hold_count: int
    max_hops: int


class MstPort(TypedDict):
    """Per-interface information in one MST instance."""

    status: NotRequired[str]
    port_identifier: NotRequired[str]
    port_priority: NotRequired[int]
    port_path_cost: NotRequired[int]
    designated_root_address: NotRequired[str]
    designated_root_priority: NotRequired[int]
    designated_root_cost: NotRequired[int]
    designated_regional_root_address: NotRequired[str]
    designated_regional_root_priority: NotRequired[int]
    designated_regional_root_cost: NotRequired[int]
    designated_bridge_address: NotRequired[str]
    designated_bridge_priority: NotRequired[int]
    designated_port_id: NotRequired[str]
    message_expires_in_seconds: NotRequired[int]
    forward_delay: NotRequired[int]
    forwarding_transitions: NotRequired[int]
    bpdu: NotRequired[BpduCounts]
    mrecords: NotRequired[BpduCounts]


class MstDetail(TypedDict):
    """Bridge and root priorities include the separately printed system ID."""

    mapped_vlans: list[str]
    bridge_address: NotRequired[str]
    bridge_priority: NotRequired[int]
    bridge_base_priority: NotRequired[int]
    bridge_sys_id_ext: NotRequired[int]
    root_address: NotRequired[str]
    root_priority: NotRequired[int]
    root_base_priority: NotRequired[int]
    root_sys_id_ext: NotRequired[int]
    root_for: NotRequired[str]
    root_port: NotRequired[str]
    root_cost: NotRequired[int]
    remaining_hops: NotRequired[int]
    operational: NotRequired[MstTimes]
    configured: NotRequired[MstTimes]
    interfaces: NotRequired[dict[InterfaceName, MstPort]]


class ShowSpanningTreeMstDetailResult(TypedDict):
    """Parsed 'show spanning-tree mst detail' output."""

    instances: dict[MstInstanceNumber, MstDetail]


def _merge(entry: dict, fields: dict, line: str) -> None:
    if entry.keys() & fields.keys():
        raise ValueError(f"Duplicate MST detail: {line}")
    entry.update(fields)


def _new_port(match: re.Match[str], number: str, instance: dict) -> dict:
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    ports = instance.setdefault("interfaces", {})
    if match[2] != number or name in ports:
        raise ValueError(f"Unexpected or repeated MST port: {match[0]}")
    ports[name] = detail_fields(match[0], {"status": match[3]})
    return ports[name]


def _instance_fields(line: str) -> dict:
    if m := _ID.fullmatch(line):
        kind = m[1].lower()
        return detail_fields(
            line,
            {f"{kind}_address": m[2]},
            **{
                f"{kind}_priority": m[3],
                f"{kind}_base_priority": m[4],
                f"{kind}_sys_id_ext": m[5],
            },
        )
    if m := _LOCAL.fullmatch(line):
        return detail_fields(line, {"root_for": m[1]})
    if m := _PATH.fullmatch(line):
        fields = detail_fields(line, root_cost=m[2], remaining_hops=m[3])
        if reported(m[1]):
            fields["root_port"] = canonical_interface_name(m[1], os=OS.CISCO_IOSXE)
        return fields
    if m := _TIMES.fullmatch(line):
        key = "tx_hold_count" if m[5] == "txholdcount" else "max_hops"
        times = detail_fields(
            line, hello_time=m[2], forward_delay=m[3], max_age=m[4], **{key: m[6]}
        )
        return {m[1].lower(): times}
    raise ValueError(f"Invalid MST instance detail: {line}")


def _port_fields(line: str) -> dict:
    if m := _PORT_INFO.fullmatch(line):
        return detail_fields(
            line, {"port_identifier": m[1]}, port_priority=m[2], port_path_cost=m[3]
        )
    if m := _DESIGNATED.fullmatch(line):
        kind = (
            "designated_root"
            if m[1] == "Designated root"
            else "designated_regional_root"
        )
        return detail_fields(
            line,
            {f"{kind}_address": m[2]},
            **{f"{kind}_priority": m[3], f"{kind}_cost": m[4]},
        )
    if m := _BRIDGE.fullmatch(line):
        return detail_fields(
            line,
            {"designated_bridge_address": m[1], "designated_port_id": m[3]},
            designated_bridge_priority=m[2],
        )
    if m := _TIMERS.fullmatch(line):
        return detail_fields(
            line,
            message_expires_in_seconds=m[1],
            forward_delay=m[2],
            forwarding_transitions=m[3],
        )
    if m := _BPDU.fullmatch(line):
        field = "mrecords" if m[1] else "bpdu"
        return {field: detail_fields(line, sent=m[2], received=m[3])}
    raise ValueError(f"Invalid MST port detail: {line}")


def _mapped_vlans(match: re.Match[str]) -> list[str]:
    if not reported(match[2]):
        return []
    ranges = match[2].split(",")
    if not all(re.fullmatch(r"\d+(?:-\d+)?", item) for item in ranges):
        raise ValueError(f"Invalid MST VLANs: {match[0]}")
    return ranges


@register(OS.CISCO_IOSXE, "show spanning-tree mst detail")
class ShowSpanningTreeMstDetailParser(
    BaseParser[
        ShowSpanningTreeMstDetailResult, "ShowSpanningTreeMstDetailResultWithNulls"
    ]
):
    """Parse 'show spanning-tree mst detail' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeMstDetailResult:
        """Read the instance header and its optional port blocks."""
        instances: dict[str, MstDetail] = {}
        instance: dict | None = None
        port: dict | None = None
        number = ""
        for raw in vlan_lines(output):
            line = " ".join(raw.split())
            if match := _INSTANCE.fullmatch(line):
                number = match[1]
                if number in instances:
                    raise ValueError(f"Duplicate MST instance: {line}")
                instance = {"mapped_vlans": _mapped_vlans(match)}
                instances[number] = cast(MstDetail, instance)
                port = None
            elif instance is None:
                raise ValueError(f"Expected MST instance: {line}")
            elif match := _PORT.fullmatch(line):
                port = _new_port(match, number, instance)
            elif port is None:
                _merge(instance, _instance_fields(line), line)
            else:
                _merge(port, _port_fields(line), line)
        if not instances:
            raise ValueError("Missing MST details")
        return {"instances": instances}
