"""Parse IOS-XE FED QoS interface profile output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fed_qos import (
    HEX,
    TRUE_FALSE,
    Y_N,
    Policy,
    fields,
    numbers,
    policy,
    report,
    true_false,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_qos_interface_profile import (
        ShowPlatformSoftwareFedQosInterfaceProfileResultWithNulls,
    )


ProfileOid = Annotated[str, SchemaDoc("QoS or queue profile object ID.")]
Marking = Annotated[str, SchemaDoc("Marking table heading, such as DSCP or COS_DEI.")]
InputValue = Annotated[str, SchemaDoc("Input marking value.")]
TrafficClass = Annotated[str, SchemaDoc("Traffic class number.")]
AclType = Annotated[str, SchemaDoc("ACL address family or MAC.")]


class MappingEntry(TypedDict, total=False):
    """Ingress or egress remapping columns."""

    remap: int
    encap: int
    qos_group: int
    tc: int
    dp: str
    meter: bool
    mc_offset: int
    etos: int
    epcp: int
    eexp: int
    ile: bool
    counter_offset: int


class Colors(TypedDict, total=False):
    """Markdown values by color."""

    green: int
    yellow: int
    red: int


class Markdown(TypedDict):
    """Markdown table map."""

    oid: str
    tables: dict[Marking, dict[InputValue, Colors]]


class Action(TypedDict, total=False):
    """Result action for one ACL entry."""

    remark_value: int
    encap_value: int
    qos_group: int
    traffic_class: int
    drop_precedence: str
    overwrite_phb: bool
    overwrite_qos_group: bool
    overwrite_encap: bool
    overwrite_fwd_tag: bool
    meter_enabled: bool
    meter_or_counter_offset: int


class Ace(TypedDict, total=False):
    """Match values, masks, ranges and optional action."""

    class_id: str
    ipv4_src: str
    ipv4_src_mask: str
    ipv4_dst: str
    ipv4_dst_mask: str
    ipv6_src: str
    ipv6_src_mask: str
    ipv6_dst: str
    ipv6_dst_mask: str
    mac_src: str
    mac_src_mask: str
    mac_dst: str
    mac_dst_mask: str
    protocol: str
    protocol_mask: str
    dscp: str
    dscp_mask: str
    tcp_flags: str
    tcp_flags_mask: str
    ip_flags: str
    ip_flags_mask: str
    ttl_start: str
    ttl_end: str
    src_port_start: str
    src_port_end: str
    dst_port_start: str
    dst_port_end: str
    nbar_app_attrib: str
    nbar_app_attrib_mask: str
    ethertype: str
    ethertype_mask: str
    cos: str
    cos_mask: str
    vlan_start: str
    vlan_end: str
    result_action: Action


class Acl(TypedDict):
    """Unnumbered entries in ACL evaluation order."""

    oid: NotRequired[str]
    l3_oid: NotRequired[str]
    l2_oid: NotRequired[str]
    ace_count: int
    entries: list[Ace]


class Meter(TypedDict):
    """Rates and profiles for one position in a meter set."""

    cir: NotRequired[int]
    eir: NotRequired[int]
    profile_oid: str
    action_profile_oid: str


class Scheduler(TypedDict):
    """Scheduler associated with the bound port."""

    oid: str
    asic: str
    programmable: NotRequired[bool]
    logical_port: NotRequired[str]


class VoqSet(TypedDict):
    """VOQ set identifiers and state."""

    oid: str
    device: str
    base_voq_id: str
    size: NotRequired[int]
    state: NotRequired[str]
    flush: NotRequired[str]
    empty: NotRequired[bool]


class Bind(TypedDict, total=False):
    """Port, meter and queue bindings."""

    source: str
    asic: str
    port_type: str
    iqp_counter_size: int
    iqp_counter_oid: str
    eqp_counter_size: int
    eqp_counter_oid: str
    meter_type: str
    meter_set_oid: str
    meter_count: int
    meters: list[Meter]
    system_port_oid: str
    port_oid: str
    speed: int
    port_internal_state: str
    trust_type_mode: str
    state: str
    speed_bps: int
    trust: str
    scheduler: Scheduler
    voq_set: VoqSet


class Profile(TypedDict, total=False):
    """QoS or egress queue profile and any associated sections."""

    policy: Policy
    source: str
    direction: str
    ref_count: int
    counter_count: int
    meter_count: int
    marking_source: str
    need_filter_table_update: str
    tunnel_mode: str
    tables: dict[Marking, dict[InputValue, MappingEntry]]
    markdown: Markdown
    profile_id: str
    device: str
    total_queues: int
    priority_queues: int
    traffic_class_to_queue: dict[TrafficClass, str]
    acls: dict[AclType, Acl]
    bind: Bind


class ShowPlatformSoftwareFedQosInterfaceProfileResult(TypedDict, total=False):
    """Profiles by object ID and any policy or ACL printed without a profile."""

    profiles: dict[ProfileOid, Profile]
    policy: Policy
    acls: dict[AclType, Acl]


_INGRESS = "Remap Encap Qos Group TC DP Meter MCOffset"
_EGRESS = "Remap ETOS EPCP EExp ILE CounterOffset"


def _table(lines: Lines, keys: str) -> dict[str, dict[str, int | str | bool]]:
    table: dict[str, dict[str, int | str | bool]] = {}
    while row := lines.take(r"(\d+) (.+)"):
        entry = values(
            row[0],
            keys,
            re.findall(CELL, row[2]),
            strings="dp",
            flags={"meter": Y_N, "ile": Y_N},
        )
        add(table, row[1], entry, row[0])
    if not table:
        raise ValueError(f"Expected marking rows: {lines.next_line}")
    return table


def _markdown(lines: Lines, oid: str) -> Markdown:
    result = Markdown(oid=oid, tables={})
    while h := lines.take(r"(\S+) Green Yellow Red"):
        table = cast(dict[str, Colors], _table(lines, "green yellow red"))
        add(result["tables"], h[1], table, h[0])
    if not result["tables"]:
        raise ValueError(f"Missing markdown tables: {lines.next_line}")
    return result


def _profile(lines: Lines, h: re.Match[str]) -> tuple[str, Profile]:
    oid = lines.expect(rf"OID: ({HEX})")[1]
    data = fields(
        lines,
        {
            "Ref Count": "ref_count",
            "No of Counter": "counter_count",
            "No of meters": "meter_count",
            "Marking source": "marking_source",
            "Need filter table update": "need_filter_table_update",
            "Tunnel Mode": "tunnel_mode",
        },
        "ref_count counter_count meter_count",
    )
    profile = cast(Profile, {"source": h[1], "direction": h[2], **data})
    while header := lines.take(rf"(\S+) ({_INGRESS}|{_EGRESS})"):
        keys = (
            "remap encap qos_group tc dp meter mc_offset"
            if header[2] == _INGRESS
            else "remap etos epcp eexp ile counter_offset"
        )
        table = cast(dict[str, MappingEntry], _table(lines, keys))
        add(profile.setdefault("tables", {}), header[1], table, header[0])
    if md := lines.take(rf"Markdown Table-Map OID: ({HEX})"):
        profile["markdown"] = _markdown(lines, md[1])
    return oid, profile


def _queue_profile(lines: Lines, h: re.Match[str]) -> tuple[str, Profile]:
    row = lines.expect(rf"Profile: ID ({HEX}), OID ({HEX}), Ref Count ({NUMBER})")
    device = lines.expect(r"Device: (\d+)")[1]
    counts = lines.expect(rf"Queues: total ({NUMBER}), priority ({NUMBER})")
    lines.expect("Traffic class to queue map")
    lines.expect("TC Queue")
    queues: dict[str, str] = {}
    while q := lines.take(r"(\d+) (\d+)"):
        add(queues, q[1], q[2], q[0])
    if not queues:
        raise ValueError(f"Missing TC mapping: {lines.next_line}")
    return row[2], Profile(
        source=h[1],
        direction=h[2],
        profile_id=row[1],
        **numbers(row[0], "ref_count", [row[3]]),
        device=device,
        **numbers(counts[0], "total_queues priority_queues", [counts[1], counts[2]]),
        traffic_class_to_queue=queues,
    )


_ACTION = {
    "Remark value": "remark_value",
    "Encap value": "encap_value",
    "QOS Group": "qos_group",
    "Traffic Class": "traffic_class",
    "Drop Precedence": "drop_precedence",
    "Overwrite PHB": "overwrite_phb",
    "Overwrite QOS Group": "overwrite_qos_group",
    "Overwrite Encap": "overwrite_encap",
    "Overwrite Fwd Tag": "overwrite_fwd_tag",
    "Meter Enabled": "meter_enabled",
    "Meter or Counter offset": "meter_or_counter_offset",
}

_MASKS = {
    "IPv4 Src",
    "IPv4 Dst",
    "IPv6 Src",
    "IPv6 Dst",
    "MAC Src",
    "MAC Dst",
    "Protocol",
    "DSCP",
    "TCP Flags",
    "IP Flags",
    "NBAR App Attrib",
    "Ethertype",
    "COS",
}
_RANGES = {"TTL", "Src Port", "Dst Port", "Vlan"}


def _ace(lines: Lines) -> Ace:
    data: dict[str, object] = {"class_id": lines.expect(rf"Class id: ({HEX})")[1]}
    cell = rf"({PLACEHOLDER}|[^/ ]+)"
    while row := lines.take(rf"(.+?)(/Mask| Start/End): {cell}/{cell}"):
        mask = row[2] == "/Mask"
        if row[1] not in (_MASKS if mask else _RANGES):
            raise ValueError(f"Unexpected ACE key: {row[0]}")
        key = row[1].lower().replace(" ", "_")
        add(data, key if mask else key + "_start", row[3], row[0])
        add(data, key + "_mask" if mask else key + "_end", row[4], row[0])
    if lines.take("Result Action"):
        lines.expect(r"\.+")
        data["result_action"] = fields(
            lines,
            _ACTION,
            "remark_value encap_value qos_group traffic_class meter_or_counter_offset",
            flags={
                "overwrite_phb": Y_N,
                "overwrite_qos_group": Y_N,
                "overwrite_encap": Y_N,
                "overwrite_fwd_tag": Y_N,
                "meter_enabled": Y_N,
            },
        )
    return cast(
        Ace,
        {
            k: v
            for k, v in data.items()
            if not isinstance(v, str) or not is_placeholder(v)
        },
    )


_ACL = rf"(\S+) ACL \(OID(?:: ({HEX})|\(L3/L2\): ({HEX})/({HEX})), No of ACEs: (\d+)\)"


def _acls(lines: Lines) -> dict[str, Acl]:
    acls: dict[str, Acl] = {}
    while h := lines.take(_ACL):
        acl = Acl(ace_count=int(h[5]), entries=[])
        if h[2]:
            acl["oid"] = h[2]
        else:
            acl["l3_oid"], acl["l2_oid"] = h[3], h[4]
        # Large tables repeat the same heading at page boundaries.
        while True:
            while lines.take(
                re.escape(h[1]) + " ACE Key/Mask"
            ) or lines.next_line.startswith("Class id:"):
                acl["entries"].append(_ace(lines))
            if len(acl["entries"]) >= acl["ace_count"] or not lines.take(
                re.escape(h[0])
            ):
                break
        if acl["ace_count"] and not acl["entries"]:
            raise ValueError(f"Expected ACE after {h[0]}: {lines.next_line}")
        add(acls, h[1], acl, h[0])
    return acls


def _meters(lines: Lines) -> list[Meter]:
    lines.expect(r"\.+")
    meters = []
    while lines.next_line.startswith("CIR:"):
        cir = lines.expect(rf"CIR: ({CELL})")
        eir = lines.expect(rf"EIR: ({CELL})")
        meters.append(
            Meter(
                **numbers(cir[0], "cir", [cir[1]]),
                **numbers(eir[0], "eir", [eir[1]]),
                profile_oid=lines.expect(rf"Profile OID: ({HEX})")[1],
                action_profile_oid=lines.expect(rf"Action Profile OID: ({HEX})")[1],
            )
        )
    if not meters:
        raise ValueError(f"Expected meter: {lines.next_line}")
    return meters


def _port(lines: Lines, row: re.Match[str], bind: Bind) -> None:
    bind["port_oid"], bind["system_port_oid"] = row[1], row[2]
    state = lines.expect(rf"State: (.+?), Speed: ({NUMBER}) bps(?:, Trust: (.+))?")
    if not is_placeholder(state[1]):
        bind["state"] = state[1]
    if not is_placeholder(state[2]):
        bind["speed_bps"] = int(state[2])
    if state[3] and not is_placeholder(state[3]):
        bind["trust"] = state[3]
    if lines.take("Scheduler"):
        h = lines.expect(rf"OID: ({HEX}), ASIC: (.+)")
        scheduler = Scheduler(oid=h[1], asic=h[2])
        if (programmable := true_false(lines, "Programmable")) is not None:
            scheduler["programmable"] = programmable
        if logical := lines.value("Logical port: (.+)"):
            scheduler["logical_port"] = logical
        bind["scheduler"] = scheduler
    if lines.take("VOQ Set"):
        v = lines.expect(
            rf"OID: ({HEX}), device (\d+), base VOQ ID (\d+), size ({NUMBER})"
        )
        s = lines.expect("State: (.+), Flush: (.+), Empty: ?(.*)")
        bind["voq_set"] = VoqSet(
            oid=v[1],
            device=v[2],
            base_voq_id=v[3],
            **numbers(v[0], "size", [v[4]]),
            **values(
                s[0],
                "state flush empty",
                [s[1], s[2], s[3]],
                strings="state flush",
                flags={"empty": TRUE_FALSE},
            ),
        )


_BIND = r"(\S+): (?:Bind Information|Interface Bind)(?: \((?:Asic:|ASIC) (\d+)\))?"


def _binding(lines: Lines, h: re.Match[str]) -> Bind:
    bind = Bind(source=h[1])
    if h[2]:
        bind["asic"] = h[2]
    if kind := lines.value("Port Type: (.+)"):
        bind["port_type"] = kind
    if counter := lines.take(rf"IQP counter: size ({NUMBER}), OID ({HEX})"):
        if not is_placeholder(counter[1]):
            bind["iqp_counter_size"] = int(counter[1])
        bind["iqp_counter_oid"] = counter[2]
    counts = fields(
        lines,
        {
            "IQP counter size": "iqp_counter_size",
            "IQP Counter OID": "iqp_counter_oid",
            "EQP counter size": "eqp_counter_size",
            "EQP Counter OID": "eqp_counter_oid",
            "Meter Type": "meter_type",
            "Meter set OID": "meter_set_oid",
            "No of meters": "meter_count",
        },
        "iqp_counter_size eqp_counter_size meter_count",
    )
    if set(bind) & counts.keys():
        raise ValueError(f"Duplicate counter in {h[0]}: {counts}")
    if lines.take("Meter Set info"):
        bind["meters"] = _meters(lines)
    if row := lines.take(rf"Port: OID ({HEX}), system port OID ({HEX})"):
        _port(lines, row, bind)
    else:
        counts.update(
            fields(
                lines,
                {
                    "System port OID": "system_port_oid",
                    "Port OID": "port_oid",
                    "Speed": "speed",
                    "Port Internal State": "port_internal_state",
                    "Trust Type mode": "trust_type_mode",
                },
                "speed",
            )
        )
    return {**bind, **counts}


def _section(
    lines: Lines, result: ShowPlatformSoftwareFedQosInterfaceProfileResult
) -> None:
    group = policy(lines) if lines.next_line.startswith("[") else None
    if h := lines.take(r"(\S+): (\S+) QOS Profile information"):
        oid, profile = _profile(lines, h)
    elif h := lines.take(r"(\S+): (\S+) Queue Profile"):
        oid, profile = _queue_profile(lines, h)
    else:
        if group:
            result["policy"] = group
        if acls := _acls(lines):
            result["acls"] = acls
        lines.finish()
        return
    if group:
        profile["policy"] = group
    if acls := _acls(lines):
        profile["acls"] = acls
    if bind := lines.take(_BIND):
        profile["bind"] = _binding(lines, bind)
    add(result.setdefault("profiles", {}), oid, profile, h[0])


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress npd detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> egress"
        " npd detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress npd detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " egress npd detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress sdk detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> egress"
        " sdk detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress sdk detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " egress sdk detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress npd",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> ingress npd"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress npd",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " ingress npd"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress npd detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> ingress"
        " npd detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress npd detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " ingress npd detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress sdk",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> ingress sdk"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress sdk",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " ingress sdk"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress sdk detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> ingress"
        " sdk detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress sdk detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " ingress sdk detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress sdk detailed"
    r" asic (?P<asic>[^\s|]+)",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> ingress"
        " sdk detailed asic <asic>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress sdk detailed"
    r" asic (?P<asic>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " ingress sdk detailed asic <asic>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress type-queue npd"
    r" detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> egress"
        " type-queue npd detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress type-queue npd"
    r" detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " egress type-queue npd detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress type-queue sdk"
    r" detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> egress"
        " type-queue sdk detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress type-queue sdk"
    r" detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " egress type-queue sdk detailed"
    ),
)
class ShowPlatformSoftwareFedQosInterfaceProfileParser(
    BaseParser[
        ShowPlatformSoftwareFedQosInterfaceProfileResult,
        "ShowPlatformSoftwareFedQosInterfaceProfileResultWithNulls",
    ]
):
    """Parse FED QoS interface profile output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedQosInterfaceProfileResult:
        """Read the reported QoS interface profile data."""
        lines = report(output)
        result = ShowPlatformSoftwareFedQosInterfaceProfileResult()
        while lines.rows:
            _section(lines, result)
        if not result:
            raise ValueError("Missing QoS profile information")
        return result
