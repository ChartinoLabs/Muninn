"""Parse Huawei SmartAX display ont info output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    Location,
    OntId,
    OntPortId,
    PortType,
    blocks,
    cells,
    columns,
    fields,
    insert,
    lines,
    match,
    number,
    number_or_word,
    ont_header,
    present,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_info_detail import (
        DisplayOntInfoDetailResultWithNulls,
    )

IpIndex = Annotated[str, SchemaDoc("ONT IP address index.")]
TContId = Annotated[str, SchemaDoc("T-CONT ID.")]
GemIndex = Annotated[str, SchemaDoc("GEM index within the T-CONT.")]
MappingIndex = Annotated[str, SchemaDoc("Mapping index within the GEM.")]
ServiceIndex = Annotated[str, SchemaDoc("Service index on the ONT port.")]


class MappingEntry(TypedDict, total=False):
    """VLAN mapping within a GEM."""

    vlan: int | str
    priority: int | str
    port_type: str
    port_id: int | str
    bundle_id: int | str
    flow_car: str
    transparent: str


class Gem(TypedDict, total=False):
    """GEM service parameters and VLAN mappings."""

    service_type: str
    encrypt: str
    cascade: str
    gem_car: int | str
    upstream_priority_queue: int | str
    downstream_priority_queue: int | str
    mappings: dict[MappingIndex, MappingEntry]


_GEM_LABELS = {
    "Serv-Type": "service_type",
    "Encrypt": "encrypt",
    "Cascade": "cascade",
    "GEM-CAR": "gem_car",
    "Upstream-priority-queue": "upstream_priority_queue",
    "Downstream-priority-queue": "downstream_priority_queue",
}


class TCont(TypedDict, total=False):
    """Bandwidth profile and GEMs for a T-CONT."""

    dba_profile_id: int
    gems: dict[GemIndex, Gem]


class LineProfile(TypedDict, total=False):
    """Line profile and T-CONT assignments."""

    id: int
    name: str
    fec_upstream_switch: str
    omcc_encrypt_switch: str
    qos_mode: str
    mapping_mode: str
    tr069_management: str
    tr069_ip_index: int
    t_conts: dict[TContId, TCont]


_LINE_PROFILE_LABELS = {
    "Line profile ID": "id",
    "Line profile name": "name",
    "FEC upstream switch": "fec_upstream_switch",
    "OMCC Encrypt switch": "omcc_encrypt_switch",
    "OMCC encrypt switch": "omcc_encrypt_switch",
    "Qos mode": "qos_mode",
    "Mapping mode": "mapping_mode",
    "Tr069 management": "tr069_management",
    "TR069 management": "tr069_management",
    "TR069 IP index": "tr069_ip_index",
}


class PortCount(TypedDict, total=False):
    """Fixed or adaptive port count."""

    port_number: int | str
    max_adaptive_number: int


class Service(TypedDict, total=False):
    """VLAN service on one subscriber port."""

    service_type: str
    s_vlan: int | str
    s_pri: int | str
    c_vlan: int | str
    c_pri: int | str
    encap: str
    s_pri_policy: str


class Port(TypedDict, total=False):
    """Port policy columns joined by port type and port ID."""

    qinq_mode: str
    priority_policy: str
    inbound: str
    outbound: str
    downstream_mode: str
    mismatch_policy: str
    dscp_mapping_table_index: int
    classification_profile_id: int
    igmp_mode: str
    igmp_vlan: int | str
    igmp_pri: int | str
    max_mac_count: int | str
    unicast_kbps: int | str
    multicast_kbps: int | str
    broadcast_kbps: int | str
    l2_isolate: str
    services: dict[ServiceIndex, Service]


class ServiceProfile(TypedDict, total=False):
    """Service settings, port counts and port policy tables."""

    id: int
    name: str
    tdm_port_type: str
    tdm_service_type: str
    mac_learning_function_switch: str
    ont_transparent_function_switch: str
    ring_check_switch: str
    ring_port_auto_shutdown: str
    ring_detect_frequency_pps: int
    ring_resume_interval_seconds: int
    ring_detect_period_seconds: int
    multicast_forward_mode: str
    multicast_forward_vlan: int | str
    multicast_mode: str
    upstream_igmp_packet_forward_mode: str
    upstream_igmp_packet_forward_vlan: int | str
    upstream_igmp_packet_priority: int | str
    native_vlan_option: str
    upstream_pq_color_policy: str
    downstream_pq_color_policy: str
    monitor_link: str
    mtu_bytes: int | str
    port_counts: dict[PortType, PortCount]
    ports: dict[PortType, dict[OntPortId, Port]]


_SERVICE_PROFILE_LABELS = {
    "Service profile ID": "id",
    "Service profile name": "name",
    "TDM port type": "tdm_port_type",
    "TDM service type": "tdm_service_type",
    "MAC learning function switch": "mac_learning_function_switch",
    "ONT transparent function switch": "ont_transparent_function_switch",
    "Ring check switch": "ring_check_switch",
    "Ring port auto-shutdown": "ring_port_auto_shutdown",
    "Ring detect frequency": "ring_detect_frequency_pps",
    "Ring resume interval": "ring_resume_interval_seconds",
    "Ring detect period": "ring_detect_period_seconds",
    "Multicast forward mode": "multicast_forward_mode",
    "Multicast forward VLAN": "multicast_forward_vlan",
    "Multicast mode": "multicast_mode",
    "Upstream IGMP packet forward mode": "upstream_igmp_packet_forward_mode",
    "Upstream IGMP packet forward VLAN": "upstream_igmp_packet_forward_vlan",
    "Upstream IGMP packet priority": "upstream_igmp_packet_priority",
    "Native VLAN option": "native_vlan_option",
    "Upstream PQ color policy": "upstream_pq_color_policy",
    "Downstream PQ color policy": "downstream_pq_color_policy",
    "Monitor link": "monitor_link",
    "MTU(byte)": "mtu_bytes",
}


class Ont(TypedDict, total=False):
    """Status, history and profile assignments of an ONT."""

    control_flag: str
    run_state: str
    config_state: str
    match_state: str
    llid: str
    dba_type: str
    distance_m: int
    last_distance_m: int
    rtt_tq: int
    battery_state: str
    power_type: str
    memory_occupation: int
    cpu_occupation: int
    temperature: int
    authentic_type: str
    sn: str
    management_mode: str
    software_work_mode: str
    multicast_mode: str
    description: str
    last_down_cause: str
    last_up_time: str
    last_down_time: str
    last_dying_gasp_time: str
    last_restart_reason: str
    online_duration: str
    system_up_duration: str
    type_d_support: str
    type_c_support: str
    isolation_state: str
    nni_type: str
    actual_nni_type: str
    last_actual_nni_type: str
    interoperability_mode: str
    power_reduction_status: str
    fec_upstream_state: str
    vs_id: int
    vs_name: str
    global_ont_id: int
    fiber_route: str
    voip_configure_method: str
    alarm_policy_profile_id: int
    alarm_policy_profile_name: str
    tr069_server_profile_id: int
    tr069_server_profile_name: str
    memory_occupation_percent: int
    cpu_occupation_percent: int
    temperature_c: int
    sn_alias: str
    ip_addresses: dict[IpIndex, str]
    line_profile: LineProfile
    service_profile: ServiceProfile


_ONT_LABELS = {
    "CPU occupation(%)": "cpu_occupation_percent",
    "Memory occupation(%)": "memory_occupation_percent",
    "Temperature(C)": "temperature_c",
    "Control flag": "control_flag",
    "Run state": "run_state",
    "Config state": "config_state",
    "Match state": "match_state",
    "ONT LLID": "llid",
    "DBA type": "dba_type",
    "ONT distance(m)": "distance_m",
    "ONT last distance(m)": "last_distance_m",
    "ONT RTT(TQ)": "rtt_tq",
    "ONT battery state": "battery_state",
    "ONT power type": "power_type",
    "Memory occupation": "memory_occupation",
    "CPU occupation": "cpu_occupation",
    "Temperature": "temperature",
    "Authentic type": "authentic_type",
    "SN": "sn",
    "Management mode": "management_mode",
    "Software work mode": "software_work_mode",
    "Multicast mode": "multicast_mode",
    "Description": "description",
    "Last down cause": "last_down_cause",
    "Last up time": "last_up_time",
    "Last down time": "last_down_time",
    "Last dying gasp time": "last_dying_gasp_time",
    "Last restart reason": "last_restart_reason",
    "ONT online duration": "online_duration",
    "ONT system up duration": "system_up_duration",
    "Type D support": "type_d_support",
    "Type C support": "type_c_support",
    "Isolation state": "isolation_state",
    "ONT NNI type": "nni_type",
    "ONT actual NNI type": "actual_nni_type",
    "Last ONT actual NNI type": "last_actual_nni_type",
    "Interoperability-mode": "interoperability_mode",
    "Power reduction status": "power_reduction_status",
    "FEC upstream state": "fec_upstream_state",
    "VS-ID": "vs_id",
    "VS name": "vs_name",
    "Global ONT-ID": "global_ont_id",
    "Fiber route": "fiber_route",
    "VoIP configure method": "voip_configure_method",
    "Alarm policy profile ID": "alarm_policy_profile_id",
    "Alarm policy profile name": "alarm_policy_profile_name",
    "TR069 server profile ID": "tr069_server_profile_id",
    "TR069 server profile name": "tr069_server_profile_name",
}


class DisplayOntInfoDetailResult(TypedDict):
    """Detailed ONT information by port and ONT ID."""

    ports: dict[Location, dict[OntId, Ont]]
    required_onts: NotRequired[int]


_T_CONT = r"<T-CONT\s+(\d+)>\s+DBA Profile-ID:\s*(\S+)"
_GEM = r"<Gem Index\s+(\d+)>"
_MAPPING_KEYS = (
    "vlan",
    "priority",
    "port_type",
    "port_id",
    "bundle_id",
    "flow_car",
    "transparent",
)
_SERVICE_KEYS = (
    "service_type",
    "s_vlan",
    "s_pri",
    "c_vlan",
    "c_pri",
    "encap",
    "s_pri_policy",
)


def _gem(rows: list[str]) -> Gem:
    settings = []
    while rows and rows[0].startswith("|"):
        row = rows.pop(0)
        settings.extend(match(r"\|(.+)\|", row)[1].split("|"))
    if not settings:
        raise ValueError(f"Missing GEM settings: {rows}")
    gem = cast(
        Gem,
        fields(
            settings,
            _GEM_LABELS,
            gem_car=number_or_word,
            upstream_priority_queue=number_or_word,
            downstream_priority_queue=number_or_word,
        ),
    )
    if rows:
        mappings: dict[str, MappingEntry] = {}
        entries = table(
            rows,
            "Mapping VLAN Priority Port Port Bundle Flow Transparent",
            "index type ID ID CAR",
        )
        starts = [m.start() for m in re.finditer(r"\S+", rows[0])]
        for row in entries:
            index, *values = cells(row, starts)
            number(index, row)
            data = columns(
                row,
                values,
                _MAPPING_KEYS,
                vlan=number_or_word,
                priority=number_or_word,
                port_id=number_or_word,
                bundle_id=number_or_word,
            )
            insert(mappings, index, cast(MappingEntry, data), row)
        gem["mappings"] = mappings
    return gem


def _line_profile(rows: list[str]) -> LineProfile:
    start = next(
        (i for i, row in enumerate(rows) if row.startswith("<T-CONT")), len(rows)
    )
    profile = cast(
        LineProfile,
        fields(rows[:start], _LINE_PROFILE_LABELS, id=int, tr069_ip_index=int),
    )
    if start == len(rows):
        return profile
    t_conts: dict[str, TCont] = {}
    for header, body in blocks(rows[start:], _T_CONT):
        entry = TCont()
        if present(header[2]):
            entry["dba_profile_id"] = number(header[2], header[0])
        if body:
            for gem, details in blocks(body, _GEM):
                insert(entry.setdefault("gems", {}), gem[1], _gem(details), gem[0])
        insert(t_conts, header[1], entry, header[0])
    profile["t_conts"] = t_conts
    return profile


_PORT_COLUMNS = {
    "Port-type Port-ID QinQmode PriorityPolicy Inbound Outbound": (
        "qinq_mode",
        "priority_policy",
        "inbound",
        "outbound",
    ),
    "Port-type Port-ID DownstreamMode MismatchPolicy": (
        "downstream_mode",
        "mismatch_policy",
    ),
    "Port-type Port-ID Dscp-mapping-table-index": ("dscp_mapping_table_index",),
    "Port-type Port-ID Dscp-mapping-table-index Classification-profile-id": (
        "dscp_mapping_table_index",
        "classification_profile_id",
    ),
    "Port-type Port-ID IGMP-mode IGMP-VLAN IGMP-PRI Max-MAC-Count": (
        "igmp_mode",
        "igmp_vlan",
        "igmp_pri",
        "max_mac_count",
    ),
    "Port-type Port-ID Traffic-suppress Traffic-suppress Traffic-suppress": (
        "unicast_kbps",
        "multicast_kbps",
        "broadcast_kbps",
    ),
    "Port-type Port-ID L2-isolate": ("l2_isolate",),
}
_SERVICE_HEADER = "Port Port Service-type Index S-VLAN S-PRI C-VLAN C-PRI ENCAP S-PRI"
_COUNT_HEADER = "Port-type Port-number"


def _port_counts(heading: str, rows: list[str]) -> dict[str, PortCount]:
    keys: tuple[str, ...] = ("port_number",)
    if heading == _COUNT_HEADER + " Max-adaptive-number":
        keys += ("max_adaptive_number",)
    elif heading != _COUNT_HEADER:
        raise ValueError(f"Invalid port count heading: {heading}")
    counts: dict[str, PortCount] = {}
    for row in rows:
        found = match(r"(\S+)\s+(.+)", row)
        data = columns(
            row,
            found[2],
            keys,
            port_number=number_or_word if len(keys) > 1 else int,
            max_adaptive_number=int,
        )
        insert(counts, found[1], cast(PortCount, data), row)
    return counts


def _add_service(entry: Port, row: str, values: list[str]) -> None:
    index = values.pop(1)
    number(index, row)
    data = columns(
        row,
        values,
        _SERVICE_KEYS,
        s_vlan=number_or_word,
        c_vlan=number_or_word,
        s_pri=number_or_word,
        c_pri=number_or_word,
    )
    insert(entry.setdefault("services", {}), index, cast(Service, data), row)


def _port_table(profile: ServiceProfile, heading: str, rows: list[str]) -> None:
    starts = [m.start() for m in re.finditer(r"\S+", rows.pop(0))]
    if heading == _SERVICE_HEADER:
        rows = table(rows, "type ID POLICY")
    elif heading not in _PORT_COLUMNS:
        raise ValueError(f"Invalid port table: {heading}")
    elif "Traffic-suppress" in heading:
        rows = table(rows, "unicast(kbps) multicast(kpbs) broadcast(kbps)")
    seen: set[tuple[str, str]] = set()
    for row in rows:
        kind, index, *values = cells(row, starts)
        key = kind, index
        if key in seen or not present(kind) or not index.isdecimal():
            raise ValueError(f"Duplicate or missing port: {row}")
        ports = profile.setdefault("ports", {}).setdefault(kind, {})
        entry = ports.setdefault(index, Port())
        if heading == _SERVICE_HEADER:
            _add_service(entry, row, values)
        else:
            seen.add(key)
            data = columns(
                row,
                values,
                _PORT_COLUMNS[heading],
                dscp_mapping_table_index=int,
                classification_profile_id=int,
                igmp_vlan=number_or_word,
                igmp_pri=number_or_word,
                max_mac_count=number_or_word,
                unicast_kbps=number_or_word,
                multicast_kbps=number_or_word,
                broadcast_kbps=number_or_word,
            )
            for name, value in data.items():
                insert(cast(dict, entry), name, value, row)


def _service_profile(rows: list[str]) -> ServiceProfile:
    settings = []
    tables: dict[str, list[str]] = {}
    for row in rows:
        if ":" in row:
            settings.append(_ring_setting(row))
        elif row.startswith(("Port-type ", "Port ")):
            heading = " ".join(row.split())
            insert(tables, heading, [row], row)
        elif tables:
            tables[next(reversed(tables))].append(row)
        else:
            raise ValueError(f"Invalid service profile: {row}")
    profile = cast(
        ServiceProfile,
        fields(
            settings,
            _SERVICE_PROFILE_LABELS,
            id=int,
            ring_detect_frequency_pps=int,
            ring_resume_interval_seconds=int,
            ring_detect_period_seconds=int,
            multicast_forward_vlan=number_or_word,
            upstream_igmp_packet_forward_vlan=number_or_word,
            upstream_igmp_packet_priority=number_or_word,
            mtu_bytes=number_or_word,
        ),
    )
    for heading, data in tables.items():
        if len(data) < 2:
            raise ValueError(f"Missing port data: {heading}")
        if heading.startswith(_COUNT_HEADER):
            insert(
                cast(dict, profile),
                "port_counts",
                _port_counts(heading, data[1:]),
                heading,
            )
        else:
            _port_table(profile, heading, data)
    return profile


def _ring_setting(row: str) -> str:
    for label, unit in (
        ("Ring detect frequency", "pps"),
        ("Ring resume interval", "s"),
        ("Ring detect period", "s"),
    ):
        if row.startswith(label) and row.endswith(f"({unit})"):
            return row.removesuffix(f"({unit})").rstrip()
    return row


def _attributes(rows: list[str]) -> Ont:
    settings = []
    addresses: dict[str, str] = {}
    for row in rows:
        if address := re.fullmatch(r"ONT IP (\d+) address/mask\s*:\s*(\S+)", row):
            insert(addresses, address[1], address[2], row)
        else:
            settings.append(row)
    data = fields(
        _units(settings),
        _ONT_LABELS,
        distance_m=int,
        last_distance_m=int,
        rtt_tq=int,
        memory_occupation=int,
        cpu_occupation=int,
        temperature=int,
        vs_id=int,
        global_ont_id=int,
        alarm_policy_profile_id=int,
        tr069_server_profile_id=int,
        cpu_occupation_percent=int,
        memory_occupation_percent=int,
        temperature_c=int,
    )
    addresses = {key: value for key, value in addresses.items() if present(value)}
    if addresses:
        data["ip_addresses"] = addresses
    if sn := re.fullmatch(r"(\S+)\s+\((.+)\)", str(data.get("sn", ""))):
        del data["sn"]
        if present(sn[1]):
            data["sn"] = sn[1]
        if present(sn[2]):
            data["sn_alias"] = sn[2]
    return cast(Ont, data)


def _units(rows: list[str]) -> list[str]:
    # Some releases omit the units on these three readings.
    result = []
    for row in rows:
        if percent := re.fullmatch(r"((?:CPU|Memory) occupation)\s*:\s*(\S+)%", row):
            row = f"{percent[1]}(%): {percent[2]}"
        elif temp := re.fullmatch(r"Temperature\s*:\s*(\S+)\(C\)", row):
            row = f"Temperature(C): {temp[1]}"
        result.append(row)
    return result


_NOTES = {
    "Notes: * indicates Discrete TCONT(TCONT Unbound)",
    "Notes: Run the display traffic table ip command to query",
    "traffic table configuration",
    "Notes: * indicates the discretely configured traffic profile",
    "Notes: * indicates the discretely configured traffic profile,",
    "run the display traffic table ip command to query",
    "traffic table configuration.",
    "Notes: * indicates transparent attribute of the vlan",
}


def _detail(rows: list[str]) -> Ont:
    sections: dict[str, list[str]] = {}
    attributes: list[str] = []
    current = attributes
    for row in rows:
        if row in _NOTES:
            continue
        if row.startswith(("Line profile ", "Service profile ")):
            name = row.split()[0]
            if current is not sections.get(name):
                current = []
                insert(sections, name, current, row)
        elif row.startswith(("Alarm policy profile", "TR069 server profile")):
            current = attributes
        current.append(row)
    ont = _attributes(attributes)
    if "Line" in sections:
        ont["line_profile"] = _line_profile(sections["Line"])
    if "Service" in sections:
        ont["service_profile"] = _service_profile(sections["Service"])
    if not ont:
        raise ValueError(f"Missing ONT details: {rows}")
    return ont


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont info (?P<frame>\d+) (?P<slot>\d+)",
    doc_template="display ont info <frame> <slot>",
)
@register(
    OS.HUAWEI_SMARTAX,
    r"display ont info (?P<frame>\d+) (?P<slot>\d+) (?P<port>\d+) (?P<ont>\d+)",
    doc_template="display ont info <frame> <slot> <port> <ont>",
)
@register(
    OS.HUAWEI_SMARTAX,
    r"display ont info by-sn (?P<sn>[^\s|]+)",
    doc_template="display ont info by-sn <sn>",
)
class DisplayOntInfoDetailParser(
    BaseParser[DisplayOntInfoDetailResult, "DisplayOntInfoDetailResultWithNulls"]
):
    """Parse display ont info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntInfoDetailResult:
        """Read the reported ont info detail data."""
        rows = lines(output)
        result = DisplayOntInfoDetailResult(ports={})
        for i, row in enumerate(rows):
            if total := re.fullmatch(r"The number of required ONTs\s*:\s*(\S+)", row):
                if i + 1 < len(rows):
                    raise ValueError(f"Unexpected data after ONT count: {rows[i + 1]}")
                if present(total[1]):
                    result["required_onts"] = number(total[1], row)
                rows.pop()
                break
        for header, body in blocks(rows, rf"F/S/P\s*:\s*{FSP}"):
            location, index = ont_header([header[0], *body[:1]])
            insert(
                result["ports"].setdefault(location, {}),
                index,
                _detail(body[1:]),
                body[0],
            )
        return result
