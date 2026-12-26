"""Parse IOS-XE module interface status."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import counters
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_subslot_module_interface_status import (  # noqa: E501
        ShowPlatformHardwareSubslotModuleInterfaceStatusResultWithNulls,
    )

QueueNumber = Annotated[str, SchemaDoc("Transmit queue number.")]
Priority = Annotated[str, SchemaDoc("QoS priority label.")]


class MacStatus(TypedDict):
    """MAC port attributes, separate from the configured link settings."""

    hw_port: NotRequired[int]
    lport: NotRequired[int]
    speed: NotRequired[int | str]
    duplex: NotRequired[str]
    link: NotRequired[str]
    link_en: NotRequired[str]
    tx_pause: NotRequired[str]
    rx_pause: NotRequired[str]
    forcedlink: NotRequired[str]
    forcedfc: NotRequired[str]


class QosProfile(TypedDict):
    """QoS profile and traffic classification."""

    profile: NotRequired[int]
    cos: NotRequired[int]
    tc: NotRequired[int]


class PriorityQueue(TypedDict):
    """Scheduling parameters for one priority."""

    cos: NotRequired[int]
    tc: NotRequired[int]
    config_weight: NotRequired[int]
    config_bw: NotRequired[int]
    sche_weight: NotRequired[int]


class InterfaceEntry(TypedDict):
    """Operational and configured module interface parameters."""

    iid: NotRequired[str]
    mac_status: NotRequired[MacStatus]
    fec_mode: NotRequired[str]
    ipg: NotRequired[int]
    network: NotRequired[str]
    link: NotRequired[str]
    link_config: NotRequired[str]
    speed: NotRequired[int | str]
    speed_config: NotRequired[str]
    duplex: NotRequired[str]
    duplex_config: NotRequired[str]
    config: NotRequired[str]
    mtu: NotRequired[int]
    rx_pause: NotRequired[str]
    rx_pause_config: NotRequired[str]
    tx_pause: NotRequired[str]
    tx_pause_config: NotRequired[str]
    in_band_auto_negotiation: NotRequired[str]
    vlan_mode: NotRequired[str]
    native_vlan: NotRequired[str]
    native_vlan_config: NotRequired[str]
    protected_port: NotRequired[str]
    qos_mode: NotRequired[str]
    qos_default_priority: NotRequired[int]
    mac_learning: NotRequired[str]
    learn: NotRequired[str]
    cmd: NotRequired[str]
    na_to_cpu: NotRequired[str]
    storm_ctrl_bcast: NotRequired[str]
    storm_ctrl_mcast: NotRequired[str]
    storm_ctrl_ucast: NotRequired[str]
    storm_ctrl_uucast: NotRequired[str]
    mac_filtering: NotRequired[str]
    mac: NotRequired[str]
    pve: NotRequired[str]
    target_port: NotRequired[int]
    is_trunk: NotRequired[str]
    nested_vlan: NotRequired[str]
    vlan: NotRequired[str]
    tail_drop_profile: NotRequired[int]
    sche_profile: NotRequired[int]
    default_priority: NotRequired[int]
    up_override: NotRequired[str]
    trust_mode: NotRequired[str]
    exp: NotRequired[str]
    cos_bit_vec: NotRequired[str]
    exp_bit_vec: NotRequired[str]
    dscp_bit_vec: NotRequired[str]
    common_qos_profile_start: NotRequired[int]
    common_qos_profile_end: NotRequired[int]
    qos_profiles: NotRequired[dict[Priority, QosProfile]]
    sp_tx_queue: NotRequired[int]
    tx_pause_status: NotRequired[str]
    xoff_thres: NotRequired[int]
    plim_threshold_percent: NotRequired[int]
    buff_size: NotRequired[int]
    xon_thres: NotRequired[int]
    fc_mode: NotRequired[str]
    priority_queues: NotRequired[dict[Priority, PriorityQueue]]
    port_tx_buff: NotRequired[int]
    queue_tx_buff: NotRequired[dict[QueueNumber, int]]


class ShowPlatformHardwareSubslotModuleInterfaceStatusResult(TypedDict):
    """Module interface status by canonical interface name."""

    interfaces: dict[InterfaceName, InterfaceEntry]


_MAC_FIELDS = {
    "hw_port",
    "lport",
    "speed",
    "duplex",
    "link",
    "link_en",
    "tx_pause",
    "rx_pause",
    "forcedlink",
    "forcedfc",
}
_INTEGERS = {
    "hw_port",
    "lport",
    "ipg",
    "mtu",
    "qos_default_priority",
    "target_port",
    "tail_drop_profile",
    "sche_profile",
    "default_priority",
    "common_qos_profile_start",
    "common_qos_profile_end",
    "sp_tx_queue",
    "xoff_thres",
    "plim_threshold_percent",
    "buff_size",
    "xon_thres",
    "port_tx_buff",
}
# The two MAC formats use different labels for VLAN, QoS and protection.
_FIELDS = (
    (rf"fec_mode ({CELL})", ("fec_mode",)),
    (rf"IPG ({CELL})", ("ipg",)),
    (r"(\S+_NETWORK)", ("network",)),
    (
        r"link (.+?)\(config (.+?)\), speed (.+?)\(config (.+?)\), "
        rf"duplex (.+?)\(config (.+?)\), config ({CELL}), mtu ({CELL})",
        (
            "link",
            "link_config",
            "speed",
            "speed_config",
            "duplex",
            "duplex_config",
            "config",
            "mtu",
        ),
    ),
    (
        r"rx_pause (.+?)\(config (.+?)\), tx_pause (.+?)\(config (.+?)\)",
        ("rx_pause", "rx_pause_config", "tx_pause", "tx_pause_config"),
    ),
    (r"In-Band Auto-Negotiation: (.+)", ("in_band_auto_negotiation",)),
    (
        rf"Vlan cfg: (.+?) mode, native vlan ({CELL}) \(cfg ({CELL})\)",
        ("vlan_mode", "native_vlan", "native_vlan_config"),
    ),
    (rf"vlan mode (.+?), native vlan ({CELL})", ("vlan_mode", "native_vlan")),
    (r"protected port cfg: (.+)", ("protected_port",)),
    (
        rf"qos cfg: (.+?) mode, default priority ({CELL})",
        ("qos_mode", "qos_default_priority"),
    ),
    (
        rf"qos mode (.+?), default priority ({CELL})",
        ("qos_mode", "qos_default_priority"),
    ),
    (
        rf"mac learning: (.+?), learn (.+?), cmd: ({CELL}) NaToCpu:({CELL})",
        ("mac_learning", "learn", "cmd", "na_to_cpu"),
    ),
    (r"mac learning (.+?), protected port (.+)", ("mac_learning", "protected_port")),
    (
        r"storm-ctrl: bcast\((.+?)\), mcast\((.+?)\), ucast\((.+?)\), uucast\((.+?)\)",
        (
            "storm_ctrl_bcast",
            "storm_ctrl_mcast",
            "storm_ctrl_ucast",
            "storm_ctrl_uucast",
        ),
    ),
    (rf"mac_filtering: ({CELL}), mac: ({CELL})", ("mac_filtering", "mac")),
    (
        rf"PVE\s*:\s*({CELL}), target port: ({CELL}), isTrunk:({CELL})",
        ("pve", "target_port", "is_trunk"),
    ),
    (rf"nested vlan\s*:\s*({CELL}), vlan: ({CELL})", ("nested_vlan", "vlan")),
    (
        rf"tail-drop profile ({CELL}), sche_profile ({CELL})",
        ("tail_drop_profile", "sche_profile"),
    ),
    (
        rf"default priority ({CELL}), UP override ({CELL})",
        ("default_priority", "up_override"),
    ),
    (r"(.+?) Trust mode", ("trust_mode",)),
    (rf"Exp ({CELL})", ("exp",)),
    (
        rf"cos_bit_vec: ({CELL}), exp_bit_vec: ({CELL}), dscp_bit_vec: ({CELL})",
        ("cos_bit_vec", "exp_bit_vec", "dscp_bit_vec"),
    ),
    (
        rf"common qos profile \[({CELL}) - ({CELL})\]",
        ("common_qos_profile_start", "common_qos_profile_end"),
    ),
    (rf"SP Tx Queue: ({CELL})\.", ("sp_tx_queue",)),
    (
        rf"TX_PAUSE: ({CELL}) XOFF_THRES: ({CELL})"
        rf"\(plim threshold ({CELL})%, Buff-size: ({CELL})\),"
        rf"\s+XON_THRES: ({CELL})(?:, FC mode: ({CELL}))?",
        (
            "tx_pause_status",
            "xoff_thres",
            "plim_threshold_percent",
            "buff_size",
            "xon_thres",
            "fc_mode",
        ),
    ),
    (rf"Port Tx buff: ({CELL})", ("port_tx_buff",)),
)


def _store(fields: dict[str, object], key: str, value: str, line: str) -> None:
    if is_placeholder(value):
        return
    if key in _INTEGERS or (key == "speed" and value.isdecimal()):
        add(fields, key, counter_value(value, line), line)
    else:
        add(fields, key, value, line)


def _mac_status(line: str) -> MacStatus:
    fields: dict[str, object] = {}
    for item in line.partition(":")[2].split(","):
        key, _, value = item.strip().partition(" ")
        if key not in _MAC_FIELDS or not value:
            raise ValueError(f"Invalid MAC status: {line}")
        _store(fields, key, value.strip(), line)
    return cast(MacStatus, fields)


def _queue(entry: InterfaceEntry, line: str) -> None:
    if match := re.fullmatch(rf"Queue (\d+), tx buff ({CELL})", line):
        if (count := counter_value(match[2], line)) is not None:
            add(entry.setdefault("queue_tx_buff", {}), match[1], count, line)
    elif match := re.fullmatch(
        rf"(\S+) Qos Profile: ({CELL}), Cos: ({CELL}), TC: ({CELL})\.", line
    ):
        profile = cast(
            QosProfile, counters(line, profile=match[2], cos=match[3], tc=match[4])
        )
        add(entry.setdefault("qos_profiles", {}), match[1], profile, line)
    elif match := re.fullmatch(
        rf"(\S+) Queue cos:({CELL}) tc:({CELL}), config (weight|bw): ({CELL}),"
        rf" sche Weight: ({CELL})",
        line,
    ):
        queue = cast(
            PriorityQueue,
            counters(
                line,
                cos=match[2],
                tc=match[3],
                sche_weight=match[6],
                **{"config_" + match[4]: match[5]},
            ),
        )
        add(entry.setdefault("priority_queues", {}), match[1], queue, line)
    else:
        raise ValueError(f"Invalid module interface status: {line}")


def _parse_line(entry: InterfaceEntry, line: str, seen: set[str]) -> None:
    fields = cast(dict[str, object], entry)
    if line.lower().startswith("mac status:"):
        add(fields, "mac_status", _mac_status(line), line)
        return
    for pattern, keys in _FIELDS:
        if match := re.fullmatch(pattern, line):
            if seen.intersection(keys):
                raise ValueError(f"Duplicate interface setting: {line}")
            seen.update(keys)
            for key, value in zip(keys, match.groups(), strict=True):
                if value is not None:
                    _store(fields, key, value, line)
            return
    _queue(entry, line)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware subslot (?P<subslot>\d+/\d+)"
    r" module interface (?P<interface>[^\s|]+) status",
    doc_template=(
        "show platform hardware subslot <subslot> module interface <interface> status"
    ),
)
class ShowPlatformHardwareSubslotModuleInterfaceStatusParser(
    BaseParser[
        ShowPlatformHardwareSubslotModuleInterfaceStatusResult,
        "ShowPlatformHardwareSubslotModuleInterfaceStatusResultWithNulls",
    ]
):
    """Parse module interface status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareSubslotModuleInterfaceStatusResult:
        """Read module interface status."""
        interfaces: dict[str, InterfaceEntry] = {}
        for header, rows in blocks(
            cli_lines(output), rf"({INTERFACE_NAME}):(?: iid ({CELL}))?"
        ):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            entry = InterfaceEntry()
            if header[2] and not is_placeholder(header[2]):
                entry["iid"] = header[2]
            seen: set[str] = set()
            for line in rows:
                _parse_line(entry, line, seen)
            if not entry:
                raise ValueError(f"Missing interface status: {header[0]}")
            add(interfaces, name, entry, header[0])
        if not interfaces:
            raise ValueError("Missing module interface")
        return {"interfaces": interfaces}
