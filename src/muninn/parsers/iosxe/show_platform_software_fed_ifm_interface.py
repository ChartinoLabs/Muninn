"""Parse IOS-XE FED IFM interface details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fed_ifm import entry, scalar
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ifm_interface import (
        ShowPlatformSoftwareFedIfmInterfaceResultWithNulls,
    )

Asic = Annotated[str, SchemaDoc("ASIC number.")]
PortIndex = Annotated[str, SchemaDoc("Port subblock index.")]
FeatureId = Annotated[str, SchemaDoc("IFM feature ID.")]
Timestamp = Annotated[str, SchemaDoc("Event date and time, including milliseconds.")]


class Flags(TypedDict):
    """Bit mask and the flags decoded by IFM."""

    mask: str
    names: list[str]


class Feature(TypedDict, total=False):
    """References held by one IFM feature."""

    name: str
    ref_count: int


class Physical(TypedDict, total=False):
    """Physical port settings."""

    affinity: str
    lpn: int
    gpn: int
    speed_mb: int
    speed_gb: int
    speed: str
    type: str
    mtu: int
    ac_profile: str


class Port(TypedDict, total=False):
    """Hardware port objects with their printed numeric representations."""

    mac_port_oid: str
    mpp_port_oid: str
    system_port_oid: str
    system_port_gid: str
    ethernet_port_oid: str
    port_mode: str
    dense_mode_service_port_gid: str
    dense_mode_service_port_oid: str
    dense_mode_port_vid: int
    voq_oid: str


class Platform(TypedDict, total=False):
    """Port location on the ASIC."""

    asic: int
    core: int
    asic_port: int
    asic_sub_port: int
    ifg_id: int
    mac_num: int
    first_serdes: int
    last_serdes: int
    fc_mode: int | str
    fec_mode: int | str
    context_id: int


class Layer2(TypedDict, total=False):
    """Switching settings, including repeated unknown traffic controls."""

    l2_port_mode: str
    l2_port_mode_set: bool | str
    ethertype: str
    port_vlan: int
    native_vlan_trunk: int
    untagged_port_bd_vlan_access: int
    default_vlan_dot1q_tunnel: int
    native_vlan_tagging: str
    status: int | str
    ac_profile: str
    dns_punt_client_count: int
    default_vlan: int
    untagged_port_bd_vlan: int
    enabled: bool | str
    allow_dot1q: bool | str
    allow_native: bool | str
    allow_priority_tag: bool | str
    allow_unknown_unicast: list[str]
    allow_unknown_multicast: list[str]
    allow_unknown_broadcast: bool | str
    protected: bool | str
    ipv4_arp_snoop: bool | str
    ipv6_arp_snoop: bool | str
    jumbo_mtu: int
    learning_mode: int | str
    vepa: str
    app_hosting: str


class Layer3(TypedDict, total=False):
    """Routing configuration and service port objects."""

    vrf_id: str
    ipv4_routing_enabled: bool | str
    ipv6_routing_enabled: bool | str
    mpls_enabled: bool | str
    pimv4_enabled: bool | str
    pimv6_enabled: bool | str
    ipv4_mtu: int
    ipv6_mtu: int
    l3_srv_port_gid: str
    l3_srv_port_oid: str
    l3_srv_port_oid_by_asic: dict[Asic, str]


class AclObjects(TypedDict, total=False):
    """ACL objects in the order labeled by IFM."""

    eth: str
    ipv4: str
    ipv6: str


class TcpMss(TypedDict, total=False):
    """TCP MSS adjustments and ASIC ACL objects."""

    ipv4_tcp_mss_adjust: str
    ipv4_maximum_mss_value: int
    ipv6_tcp_mss_adjust: str
    ipv6_maximum_mss_value: int
    acl_oid: dict[Asic, AclObjects]


class VirtualPort(TypedDict, total=False):
    """VLAN-specific interface settings."""

    if_id: str
    parent_if_id: str
    service_port_gid: str
    service_port_oid_by_asic: dict[Asic, str]
    service_port_gid_for_punt: str
    vlan_id: int
    match_vlan: int
    default_vlan: int
    mac_learning_enable: bool | str
    stp_state: str
    stp_state_set: bool | str
    port_mode: str
    port_mode_set: bool | str
    port_tagging: str
    rx_span_enabled: bool | str
    tx_span_enabled: bool | str
    span_dest_gpn: int
    untagged: bool | str
    dense_mode_vp: bool | str


class Tunnel(TypedDict, total=False):
    """Layer 3 tunnel settings, retaining both printed mode values."""

    src_ip: str
    mtu: int
    mod_flags: str
    tun_mode: list[str]
    vrf: str
    v6_tableid: str
    tvrf: str
    ttl: int
    tos: int
    stag: int
    tun_flags: str
    tun_enabled: str


class TunnelNpd(TypedDict, total=False):
    """Tunnel hardware objects."""

    rm_handle: str
    port_gid: str
    tport_gid: str
    asic: int
    port_oid: str
    tport_oid: str
    mdt_decap_oid: str
    ing_counter_oid: str
    egr_counter_oid: str


class PortInfo(TypedDict, total=False):
    """Logical port identity."""

    handle: str
    type: str
    identifier: str
    unit: int


class Logical(TypedDict, total=False):
    """Wired client handles."""

    client_le_handle: str
    parent_identifier: str
    asic_num: str
    switch_num: str
    rewrite_type: str
    client_mac: str
    ri_handle: str
    di_handle: str
    dst_adj_handle: str
    dst_lookup_handle: str
    src_adj_handle: str
    src_lookup_handle: str


class Qos(TypedDict, total=False):
    """Trust and queue maps."""

    trust_type: str
    default_value: int
    ingress_table_map: str
    egress_table_map: str
    queue_map: str


class Cts(TypedDict, total=False):
    """TrustSec port flags and tag."""

    disable_sgacl: str
    trust: str
    propagate: str
    port_sgt: str


class ShowPlatformSoftwareFedIfmInterfaceResult(TypedDict, total=False):
    """Interface attributes, feature references, port subblocks, and events."""

    if_id: str
    interface_name: str
    interface_block_pointer: str
    interface_block_state: str
    interface_state: str
    interface_admin_mode: str
    interface_status: list[str]
    interface_ref_cnt: int
    interface_type: str
    created_time: str
    last_modified_time: str
    current_time: str
    bootup_breakout_config_done_slot: int
    bootup_breakout_config_done_port: int
    port_type: str
    port_location: str
    slot: int
    unit: int
    slot_unit: int
    num_queues: int
    snmp_if_index: int
    gpn: int
    ec_channel: int
    ec_index: int
    mtu: int
    qos_trust_type: str
    vlan_id: int
    ipv4_mtu: int
    ipv6_mtu: int
    ipv4_vrf_id: str
    ipv6_vrf_id: str
    protocol_flags: Flags
    misc_flags: Flags
    icmpv4_flags: Flags
    icmpv6_flags: Flags
    mac_address: str
    tunnel_mode: str
    hw_support: bool | str
    tunnel_vrf: str
    mac: str
    parent_if_id: str
    client_if_id: str
    client_type: int | str
    switch_num: int
    asic_num: int
    client_le: str
    dns_punt: bool | str
    ref_count: int
    feature_ref_counts: dict[FeatureId, Feature]
    port_information: PortInfo
    port_logical: Logical
    port_physical: Physical
    ports: dict[PortIndex, Port]
    platform: Platform
    port_l2: Layer2
    port_l3: Layer3
    l3_port_tcp_mss: TcpMss
    port_l3_tunnel: Tunnel
    port_l3_tunnel_npd: TunnelNpd
    port_vp: VirtualPort
    port_qos: Qos
    port_cts_null_if_id: str
    port_cts: Cts
    events_log: dict[Timestamp, list[str]]


_SUBBLOCKS = {
    "Port Physical Subblock": ("port_physical", Physical),
    "Platform Subblock": ("platform", Platform),
    "Port L2 Subblock": ("port_l2", Layer2),
    "Port L3 Subblock": ("port_l3", Layer3),
    "Port VP Subblock": ("port_vp", VirtualPort),
    "Port L3Tunnel Subblock": ("port_l3_tunnel", Tunnel),
    "Port L3Tunnel NPD Subblock": ("port_l3_tunnel_npd", TunnelNpd),
    "L3 Port Tcp MSS Subblock": ("l3_port_tcp_mss", TcpMss),
    "Port Information": ("port_information", PortInfo),
    "Port Logical Subblock": ("port_logical", Logical),
    "Port QoS Subblock": ("port_qos", Qos),
    "Port CTS Subblock": ("port_cts", Cts),
}
# These headings introduce no fields in the captured layouts.
_EMPTY_HEADINGS = {
    "IFM Feature Sub block information",
    "No Sub Blocks Present",
    "Port Netflow Subblock",
    "Port Policy Subblock",
    "List of Ingress Policies attached to an interface",
    "List of Egress Policies attached to an interface",
    "MDT GRE L3Tunnel Subblock",
}
_FEATURES = "IFM Feature Ref Counts"
_NO_FEATURES = "No Feature Reference count Present"
_EVENTS = "Events Log"
_HEADINGS = {*_SUBBLOCKS, *_EMPTY_HEADINGS, _FEATURES, _NO_FEATURES, _EVENTS}
_PORT = re.compile(r"Port Subblock \[(\d+)\]")


def _lines(output: str) -> list[str]:
    rows = cli_lines(output)
    # Some captures start with a shortened command echo or a logger suffix.
    if rows and re.fullmatch(
        r"platform software fed switch \S+ ifm if-id \S+' \+\+\+", rows[0]
    ):
        rows = cli_lines("\n".join(rows[1:]))
    if rows and re.fullmatch(
        r"(?:(?:[\w.-]+[>#]\s*)?sh platform|[\w.-]+#\$(?:show platform|rm))"
        r" software fed .+ ifm .+",
        rows[0],
    ):
        rows.pop(0)
    if not rows or not re.match(r"Interface IF_ID\s*:", rows[0]):
        raise ValueError(f"Missing IFM interface heading: {rows[:1]}")
    return rows


def _sections(rows: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    sections: dict[str, list[str]] = {}
    header: list[str] = []
    current = header
    for line in rows:
        if line in _HEADINGS or _PORT.fullmatch(line):
            current = []
            add(sections, line, current, line)
        elif line.startswith(("Ref Count :", "Port CTS Subblock is NULL")):
            # Reference counts can follow the port subblocks on wired clients.
            current = header
            current.append(line)
        else:
            current.append(line)
    return sections, header


def _key(label: str) -> str:
    return re.sub(r"[\s()/\-]+", "_", label.lower()).strip("_")


def _header_value(key: str, value: str, line: str) -> object:
    if key == "interface_type" and value == "*UNKNOWN*":
        return None
    if key == "interface_status":
        return [s.strip() for s in value.split(",") if not is_unset(s.strip())] or None
    if key in {"protocol_flags", "misc_flags", "icmpv4_flags", "icmpv6_flags"}:
        if is_unset(value):
            return None
        match = re.fullmatch(r"(0x[\da-fA-F]+)\s*\[(.*)\]", value)
        if not match:
            raise ValueError(f"Invalid IFM flags: {line}")
        return Flags(
            mask=match[1], names=[n for n in match[2].split() if not is_unset(n)]
        )
    if key == "ref_count":
        value = value.removesuffix(" (feature Ref Counts + 1)")
    return scalar(ShowPlatformSoftwareFedIfmInterfaceResult, key, value, line)


def _header(rows: list[str]) -> dict:
    fields: dict = {}
    for line in rows:
        if m := re.fullmatch(
            rf"Bootup breakout Config Done Slot ({NUMBER}): Port: ({NUMBER})", line
        ):
            add(
                fields,
                "bootup_breakout_config_done_slot",
                counter_value(m[1], line),
                line,
            )
            add(
                fields,
                "bootup_breakout_config_done_port",
                counter_value(m[2], line),
                line,
            )
        elif m := re.fullmatch(r"Port CTS Subblock is NULL if_id = (.+)", line):
            add(
                fields,
                "port_cts_null_if_id",
                scalar(ShowPlatformSoftwareFedIfmInterfaceResult, "if_id", m[1], line),
                line,
            )
        else:
            label, sep, value = line.partition(":")
            if not sep:
                raise ValueError(f"Invalid IFM attribute: {line}")
            key = "if_id" if label.strip() == "Interface IF_ID" else _key(label)
            add(fields, key, _header_value(key, value.strip(), line), line)
    return {k: v for k, v in fields.items() if v is not None}


def _events(lines: list[str]) -> dict[str, list[str]]:
    events: dict[str, list[str]] = {}
    for line in lines:
        if not (match := re.fullmatch(r"\[([^]]+)\]\s+(.+)", line)):
            raise ValueError(f"Invalid IFM event: {line}")
        events.setdefault(match[1], []).append(match[2])
    return events


def _features(lines: list[str]) -> dict[str, Feature]:
    features: dict[str, Feature] = {}
    for line in lines:
        match = re.fullmatch(r"FID\s*:\s*(\d+) \((.+)\), Ref Count\s*:\s*(.*)", line)
        if not match:
            raise ValueError(f"Invalid IFM feature reference: {line}")
        add(
            features,
            match[1],
            entry(Feature, "name ref_count", [match[2], match[3]], line),
            line,
        )
    return features


def _asic_object(fields: dict, schema: type, label: str, value: str, line: str) -> bool:
    if schema is TcpMss and (
        match := re.fullmatch(r"ACL_oid Asic\[(\d+)\] \[eth:ipv4:ipv6\]", label)
    ):
        ids = [v.strip() for v in value.split(":")]
        if is_unset(value):
            ids = [""] * 3
        if len(ids) != 3:
            raise ValueError(f"Invalid ACL objects: {line}")
        objects = entry(AclObjects, "eth ipv4 ipv6", ids, line)
        add(fields.setdefault("acl_oid", {}), match[1], objects, line)
        return True
    match = re.fullmatch(r"(.+) for Asic\[(\d+)\]", label)
    if match and (schema, match[1]) in {
        (Layer3, "L3 srv port oid"),
        (VirtualPort, "Service port oid"),
    }:
        if not is_unset(value):
            add(
                fields.setdefault(_key(match[1]) + "_by_asic", {}),
                match[2],
                value,
                line,
            )
        return True
    return False


def _subblock(schema: type, lines: list[str]) -> dict:
    fields: dict = {}
    seen: set[str] = set()
    for line in lines:
        if match := re.fullmatch(r"(.+?)\s*\.*\s*\[([^][]*)\]", line):
            label, value = match[1], match[2].strip()
        elif schema is Logical and ":" in line:
            label, _, value = line.partition(":")
            value = value.strip()
        else:
            raise ValueError(f"Invalid IFM subblock field: {line}")
        key = _key(label)
        if (schema, key) in {
            (Tunnel, "tun_mode"),
            (Layer2, "allow_unknown_multicast"),
            (Layer2, "allow_unknown_unicast"),
        }:
            if not is_unset(value):
                fields.setdefault(key, []).append(value)
            continue
        if key in seen:
            raise ValueError(f"Duplicate IFM field: {line}")
        seen.add(key)
        if _asic_object(fields, schema, label, value, line):
            continue
        if key == "speed" and (speed := re.fullmatch(r"(\d+)(GB|MB)", value)):
            key, value = f"speed_{speed[2].lower()}", speed[1]
        add(fields, key, scalar(schema, key, value, line), line)
    return {k: v for k, v in fields.items() if v is not None}


def _section(result: dict, heading: str, lines: list[str]) -> None:
    if heading in _SUBBLOCKS:
        key, schema = _SUBBLOCKS[heading]
        result[key] = _subblock(schema, lines)
    elif match := _PORT.fullmatch(heading):
        add(result.setdefault("ports", {}), match[1], _subblock(Port, lines), heading)
    elif heading == _EVENTS:
        result["events_log"] = _events(lines)
    elif heading == _FEATURES or (heading == _NO_FEATURES and not lines):
        add(result, "feature_ref_counts", _features(lines), heading)
    elif lines:
        raise ValueError(f"Unexpected row under {heading}: {lines[0]}")


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interfaces internal "
    r"(?P<interface>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> ifm interfaces internal <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interface_name "
    r"(?P<interface>[^\s|]+) vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed "
        "switch <switch> ifm interface_name <interface> vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm interface_name "
    r"(?P<interface>[^\s|]+) vlan (?P<vlan>\d+)",
    doc_template=(
        "show platform software fed <mode> ifm interface_name <interface> vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm interface_name "
    r"(?P<interface>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> ifm interface_name <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm interface_name "
    r"(?P<interface>[^\s|]+)",
    doc_template="show platform software fed <mode> ifm interface_name <interface>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed switch <switch> ifm <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed <mode> ifm <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ifm if-id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed switch <switch> ifm if-id <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ifm if-id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed <mode> ifm if-id <if-id>",
)
class ShowPlatformSoftwareFedIfmInterfaceParser(
    BaseParser[
        ShowPlatformSoftwareFedIfmInterfaceResult,
        "ShowPlatformSoftwareFedIfmInterfaceResultWithNulls",
    ]
):
    """Read FED IFM interface details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIfmInterfaceResult:
        """Parse IFM interface details."""
        rows = _lines(output)
        sections, header = _sections(rows)
        result = _header(header)
        for heading, lines in sections.items():
            _section(result, heading, lines)
        return cast(ShowPlatformSoftwareFedIfmInterfaceResult, result)
