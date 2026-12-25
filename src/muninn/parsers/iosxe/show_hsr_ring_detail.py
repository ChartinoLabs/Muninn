"""Parse IOS-XE show hsr ring detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._etherchannel import VALUE
from ._fields import add, blocks
from ._hsr_ring import RingName, rings
from ._lag import columns, interface, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hsr_ring_detail import ShowHsrRingDetailResultWithNulls


class RingParameters(TypedDict, total=False):
    """Timers and supervision frame settings."""

    redbox_mac_address: str
    node_forget_time_ms: int
    node_reboot_interval_ms: int
    entry_forget_time_ms: int
    proxy_node_forget_time_ms: int
    supervision_frame_cos_option: int
    supervision_frame_cfi_option: int
    supervision_frame_vlan_tag_option: str
    supervision_frame_mac_da: str
    supervision_frame_vlan_id: int
    supervision_frame_time_ms: int
    life_check_interval_ms: int
    pause_time_ms: int
    fpga_mode_dual_uplink_enhancement: str


class RingPort(TypedDict):
    """A numbered port in the ring."""

    port_number: int
    logical_slot_port: NotRequired[str]
    port_state: NotRequired[str]
    protocol: NotRequired[str]


class RingDetail(TypedDict, total=False):
    """HSR ring settings and member ports."""

    layer_type: str
    operation_mode: str
    num_ports: int
    max_ports: int
    port_state: str
    protocol: str
    redbox_mode: str
    ports: dict[InterfaceName, RingPort]
    parameters: RingParameters


class ShowHsrRingDetailResult(TypedDict):
    """Details by HSR ring name."""

    rings: dict[RingName, RingDetail]


_PARAMETERS = {
    "Redbox MacAddr": ("redbox_mac_address", str),
    "Node Forget Time": ("node_forget_time_ms", int),
    "Node Reboot Interval": ("node_reboot_interval_ms", int),
    "Entry Forget Time": ("entry_forget_time_ms", int),
    "Proxy Node Forget Time": ("proxy_node_forget_time_ms", int),
    "Supervision Frame COS option": ("supervision_frame_cos_option", int),
    "Supervision Frame CFI option": ("supervision_frame_cfi_option", int),
    "Supervision Frame VLAN Tag option": ("supervision_frame_vlan_tag_option", str),
    "Supervision Frame MacDa": ("supervision_frame_mac_da", str),
    "Supervision Frame VLAN id": ("supervision_frame_vlan_id", int),
    "Supervision Frame Time": ("supervision_frame_time_ms", int),
    "Life Check Interval": ("life_check_interval_ms", int),
    "Pause Time": ("pause_time_ms", int),
    "fpgamode-DualUplinkEnhancement": ("fpga_mode_dual_uplink_enhancement", str),
}


def _parameters(lines: list[str]) -> RingParameters:
    params: dict = {}
    for line in lines:
        label, sep, value = line.partition(":")
        if not sep or label not in _PARAMETERS:
            raise ValueError(f"Unexpected HSR parameter: {line}")
        key, convert = _PARAMETERS[label]
        value = value.strip()
        if not present(value.removesuffix(" ms") if key.endswith("_ms") else value):
            continue
        if key.endswith("_ms"):
            if not value.endswith(" ms"):
                raise ValueError(f"Invalid HSR timer: {line}")
            value = value.removesuffix(" ms")
        if convert is int and not value.isdecimal():
            raise ValueError(f"Invalid HSR parameter: {line}")
        add(params, key, convert(value), line)
    return cast(RingParameters, params)


_RING = {
    r"Layer type\s*=\s*(.+)": {"layer_type": str},
    r"Operation Mode\s*=\s*(.+)": {"operation_mode": str},
    rf"Ports:\s*{VALUE}\s+Maxports\s*=\s*{VALUE}": {"num_ports": int, "max_ports": int},
    r"Port state\s*=\s*(.+)": {"port_state": str},
    r"Protocol\s*=\s*(.+?)\s+Redbox Mode\s*=\s*(.+)": {
        "protocol": str,
        "redbox_mode": str,
    },
}
_PORT = {
    rf"Logical slot/port\s*=\s*{VALUE}\s+Port state\s*=\s*(.+)": {
        "logical_slot_port": str,
        "port_state": str,
    },
    r"Protocol\s*=\s*(.+)": {"protocol": str},
}


def _settings(lines: list[str], patterns: dict) -> dict:
    data: dict = {}
    for line in lines:
        for pattern, fields in patterns.items():
            if match := re.fullmatch(pattern, line):
                for key, value in columns(line, list(match.groups()), fields).items():
                    add(data, key, value, line)
                break
        else:
            raise ValueError(f"Invalid HSR setting: {line}")
    return data


def _ports(lines: list[str]) -> dict[str, RingPort]:
    ports: dict[str, RingPort] = {}
    for header, body in blocks(lines, rf"(\d+)\) Port:\s*({INTERFACE_NAME})"):
        fields = _settings(body, _PORT)
        fields["port_number"] = int(header[1])
        add(ports, interface(header[2]), cast(RingPort, fields), header[0])
    return ports


def _ring(lines: list[str]) -> RingDetail:
    end = lines.index("Ring Parameters:") if "Ring Parameters:" in lines else len(lines)
    start = lines.index("Ports in the ring:") if "Ports in the ring:" in lines else end
    data = _settings(lines[:start], _RING)
    if start < end:
        data["ports"] = _ports(lines[start + 1 : end])
    if end < len(lines):
        data["parameters"] = _parameters(lines[end + 1 :])
    if not data:
        raise ValueError(f"Missing HSR details: {lines}")
    return cast(RingDetail, data)


@register(OS.CISCO_IOSXE, "show hsr ring detail")
class ShowHsrRingDetailParser(
    BaseParser[ShowHsrRingDetailResult, "ShowHsrRingDetailResultWithNulls"]
):
    """Parse show hsr ring detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrRingDetailResult:
        """Read global settings, member states, and parameters per ring."""
        return {"rings": rings(output, _ring)}
