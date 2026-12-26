"""Parse IOS-XE show interface <interface> platform output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_interfaces import (
    _COUNTER_PATTERNS,
    CountersEntry,
    _try_parse_line,
)
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME_RE, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER, PLACEHOLDER
from ._fields import add, cli_lines, counter_value, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interface_platform import (
        ShowInterfacePlatformResultWithNulls,
    )


FeatureId = Annotated[str, SchemaDoc("Interface Manager feature ID.")]
CounterLabel = Annotated[str, SchemaDoc("Counter label in the controller column.")]


class Controller(TypedDict):
    """Controller counters, including the two transmit OAM values in CLI order."""

    transmit: NotRequired[dict[CounterLabel, int | list[int]]]
    receive: NotRequired[dict[CounterLabel, int]]
    last_update_ms_ago: NotRequired[int]


class Feature(TypedDict):
    """IFM feature reference and private subblock data."""

    name: str
    ref_count: NotRequired[int]
    private_data_ptr: NotRequired[str]


class PortInfo(TypedDict, total=False):
    """Port identification."""

    handle: str
    type: str
    identifier: str
    slot: int
    unit: int


class Physical(TypedDict, total=False):
    """Physical port subblock."""

    affinity: str
    asic_instance: str
    asic_port: int
    asic_sub_port: int
    mac_num: int
    context_id: str
    lpn: int
    gpn: int
    speed: str
    type: str
    port_le: str
    l3if_le: str
    di: str
    subif_count: int


class Layer2(TypedDict, total=False):
    """Layer 2 settings, preserving repeated allow labels in CLI order."""

    enabled: str
    allow_dot1q: str
    allow_native: str
    default_vlan: int
    allow_priority_tag: str
    allow_unknown_unicast: list[str]
    allow_unknown_multicast: list[str]
    allow_unknown_broadcast: str
    protected: str
    ipv4_arp_snoop: str
    ipv6_arp_snoop: str
    jumbo_mtu: int
    learning_mode: str
    vepa: str
    app_hosting: str


class Qos(TypedDict, total=False):
    """QoS settings and map handles."""

    trust_type: str
    default_value: int
    ingress_table_map: str
    egress_table_map: str
    queue_map: str


class Cts(TypedDict, total=False):
    """CTS settings."""

    disable_sgacl: str
    trust: str
    propagate: str
    port_sgt: str


class Manager(TypedDict, total=False):
    """Interface Manager state and port subblocks."""

    if_id: str
    name: str
    block_pointer: str
    block_state: str
    state: str
    status: str
    ref_cnt: int
    type: str
    created_time: str
    last_modified_time: str
    current_time: str
    port_type: str
    port_location: str
    slot: int
    unit: int
    slot_unit: int
    snmp_if_index: int
    gpn: int
    ec_channel: int
    ec_index: int
    port_handle: str
    lisp_v4_mobility: bool | str
    lisp_v6_mobility: bool | str
    qos_trust_type: str
    es_id: str
    label: str
    port_information: PortInfo
    physical: Physical
    l2: Layer2
    qos: Qos
    ingress_policies: list[str]
    egress_policies: list[str]
    cts: Cts
    ref_count: int
    features: dict[FeatureId, Feature]


class OutputQueueEntry(TypedDict, total=False):
    """Reported queue occupancy and limit."""

    size: int
    max: int


class InputQueueEntry(OutputQueueEntry, total=False):
    """Input queue occupancy, limit, and discard counters."""

    drops: int
    flushes: int


class PlatformInterface(TypedDict, total=False):
    """Interface state, traffic, controller, and manager data."""

    status: str
    line_protocol: str
    line_protocol_reason: str
    hardware: str
    address: str
    bia: str
    mtu_bytes: int
    bandwidth_kbps: int
    delay_usec: int
    reliability: str
    txload: str
    rxload: str
    encapsulation: str
    loopback_set: bool | str
    keepalive_seconds: int
    duplex: str
    speed: str
    media_type: str
    input_flow_control: str
    output_flow_control: str
    arp_type: str
    arp_timeout: str
    last_input: str
    last_output: str
    output_hang: str
    last_clearing: str
    input_queue: InputQueueEntry
    output_queue: OutputQueueEntry
    total_output_drops: int
    queueing_strategy: str
    input_rate_interval_minutes: int
    input_rate_bps: int
    input_rate_pps: int
    output_rate_interval_minutes: int
    output_rate_bps: int
    output_rate_pps: int
    counters: CountersEntry
    controller: Controller
    manager: Manager


class ShowInterfacePlatformResult(TypedDict):
    """Platform details by interface name."""

    interfaces: dict[InterfaceName, PlatformInterface]


_STATUS = re.compile(r"(\S+) is (.+?), line protocol is ([^(]+?)(?: \((.+)\))?")
_RATE = re.compile(
    rf"({NUMBER}) minute (input|output) rate\s+({NUMBER}) bits/sec,"
    rf"\s+({NUMBER}) packets/sec"
)
_HARDWARE = re.compile(
    rf"Hardware is ([^,]+)(?:,\s*address is ({MAC_ADDRESS}|{PLACEHOLDER})"
    rf"\s*\(bia ({MAC_ADDRESS}|{PLACEHOLDER})\))?"
)
_MEDIA = re.compile(r"([^,]+),\s*([^,]+),\s*media type is (.+)")
_ENCAP = re.compile(r"Encapsulation ([^,]+)(?:,\s*loopback (.+))?")
_MTU = re.compile(
    rf"MTU ({NUMBER}) bytes,\s*BW ({NUMBER}) Kbit/sec,\s*DLY ({NUMBER}) usec,?"
)
_LOAD = rf"(?:\d+/\d+|{PLACEHOLDER})"
_LOADS = re.compile(rf"reliability ({_LOAD}),\s*txload ({_LOAD}),\s*rxload ({_LOAD})")
_KEEPALIVE = re.compile(
    rf"Keepalive (?:set \(({NUMBER}) sec\)|{PLACEHOLDER}|not supported)"
)
_INPUT = re.compile(
    rf"Input queue:\s*({NUMBER})/({NUMBER})/({NUMBER})/({NUMBER})\s*"
    rf"\(size/max/drops/flushes\);\s*Total output drops:\s*({NUMBER})"
)
_OUTPUT = re.compile(rf"Output queue:\s*({NUMBER})/({NUMBER})\s*\(size/max\)")
# Preserve the IOS counter labels and capture groups while allowing missing readings.
_COUNTERS = [
    (re.compile(pattern.pattern.replace(r"(\d+)", rf"({NUMBER})")), fields)
    for pattern, fields in _COUNTER_PATTERNS
]
_SECTION = re.compile(r"-+ Interface (controller|Manager) status -+")
_CONTROLLER = re.compile(r"Transmit\s+(\S+)\s+Receive")
_LAST = re.compile(rf"LAST UPDATE ({NUMBER}) msecs AGO")
_COUNTER = re.compile(rf"({NUMBER})\s+(\S+(?: \S+)*)")
_REFERENCE = re.compile(rf"Ref Count\s*:\s*({NUMBER}) \(feature Ref Counts \+ 1\)")
_FEATURE = re.compile(
    r"FID\s*:\s*(\d+) \((.+?)\), (Ref Count|Private Data Ptr)\s*:\s*(.+)"
)
_BRACKET = re.compile(r"(.+?)\s*\.*\s*\[([^\]]*)\]")
_SUBBLOCKS = {
    "Port Information": ("port_information", PortInfo),
    "Port Physical Subblock": ("physical", Physical),
    "Port L2 Subblock": ("l2", Layer2),
    "Port QoS Subblock": ("qos", Qos),
    "Port CTS Subblock": ("cts", Cts),
}
_FEATURE_HEADINGS = {
    "IFM Feature Ref Counts": "Ref Count",
    "IFM Feature Sub block information": "Private Data Ptr",
}
_OTHER_HEADINGS = {"Port Netflow Subblock", "Port Policy Subblock"}
_ALIASES = {
    "AsicPort": "asic_port",
    "AsicSubPort": "asic_sub_port",
    "MacNum": "mac_num",
    "ContextId": "context_id",
}
_REPEATED = {"allow_unknown_multicast", "allow_unknown_unicast"}


def _transmit(controller: Controller, label: str, value: int, line: str) -> None:
    tx = controller.setdefault("transmit", {})
    if label == "Oam frames":
        values = cast(list[int], tx.setdefault(label, []))
        if len(values) >= 2:
            raise ValueError(f"Extra OAM counter: {line}")
        values.append(value)
    else:
        add(tx, label, value, line)


def _controller_row(result: Controller, line: str) -> None:
    # The tab at offset 39 may expand to just one space between full columns.
    receive_only = not line[:40].strip()
    cells = re.split(r"\s{2,}", line.strip(), maxsplit=1)
    if len(cells) == 1 and not receive_only and line[39:40] == " ":
        cells = [line[:39].strip(), line[40:].strip()]
    for index, cell in enumerate(cells):
        if not (match := _COUNTER.fullmatch(cell)):
            raise ValueError(f"Invalid controller counter: {line}")
        if (value := counter_value(match[1], line)) is None:
            continue
        if index or receive_only:
            add(result.setdefault("receive", {}), match[2], value, line)
        else:
            _transmit(result, match[2], value, line)


def _controller(lines: list[str], name: str) -> Controller:
    if not lines or not (header := _CONTROLLER.fullmatch(lines[0].strip())):
        raise ValueError(f"Missing controller heading: {lines[:1]}")
    if canonical_interface_name(header[1], os=OS.CISCO_IOSXE) != name:
        raise ValueError(f"Unexpected controller: {lines[0]}")
    result = Controller()
    for line in lines[1:]:
        if last := _LAST.fullmatch(line.strip()):
            if (age := counter_value(last[1], line)) is not None:
                add(cast(dict, result), "last_update_ms_ago", age, line)
            continue
        _controller_row(result, line)
    if "transmit" not in result and "receive" not in result:
        raise ValueError("Missing controller counters")
    return result


def _feature(manager: Manager, heading: str, line: str) -> None:
    if (
        not (match := _FEATURE.fullmatch(line))
        or match[3] != _FEATURE_HEADINGS[heading]
    ):
        raise ValueError(f"Invalid IFM feature: {line}")
    fid, name, label, raw = match.groups()
    entry = manager.setdefault("features", {}).setdefault(fid, Feature(name=name))
    if entry["name"] != name:
        raise ValueError(f"Conflicting feature name: {line}")
    if is_placeholder(raw):
        return
    if label == "Ref Count":
        add(cast(dict, entry), "ref_count", counter_value(raw, line), line)
    else:
        add(cast(dict, entry), "private_data_ptr", raw, line)


def _put(fields: dict, schema: type, label: str, raw: str, line: str) -> None:
    key = _ALIASES.get(label, label.lower().replace(" ", "_").replace("-", "_"))
    hint = schema.__annotations__.get(key)
    if hint not in (str, int, bool | str, list[str]) or key.endswith("_policies"):
        raise ValueError(f"Unknown interface field: {line}")
    if is_placeholder(raw):
        return
    if key in _REPEATED:
        values = fields.setdefault(key, [])
        if raw in values or len(values) >= 2:
            raise ValueError(f"Repeated port setting: {line}")
        values.append(raw)
    elif hint is int:
        add(fields, key, counter_value(raw, line), line)
    elif key in {"lisp_v4_mobility", "lisp_v6_mobility"}:
        add(fields, key, {"true": True, "false": False}.get(raw.lower(), raw), line)
    else:
        add(fields, key, raw, line)


def _manager_field(manager: Manager, section: str, line: str) -> None:
    if section in _SUBBLOCKS:
        if not (bracket := _BRACKET.fullmatch(line)):
            raise ValueError(f"Invalid port setting: {line}")
        key, schema = _SUBBLOCKS[section]
        _put(
            cast(dict, manager).setdefault(key, {}),
            schema,
            bracket[1],
            bracket[2],
            line,
        )
    elif section in _FEATURE_HEADINGS:
        _feature(manager, section, line)
    elif policy := re.fullmatch(
        r"List of (Ingress|Egress) Policies attached to an interface", line
    ):
        add(cast(dict, manager), policy[1].lower() + "_policies", [], line)
    elif not section and ":" in line:
        label, raw = line.split(":", 1)
        _put(
            cast(dict, manager),
            Manager,
            label.strip().removeprefix("Interface "),
            raw.strip(),
            line,
        )
    else:
        raise ValueError(f"Invalid manager data: {line}")


def _manager(lines: list[str], name: str) -> Manager:
    manager = Manager()
    section = ""
    seen: set[str] = set()
    for line in lines:
        if line in _SUBBLOCKS or line in _OTHER_HEADINGS or line in _FEATURE_HEADINGS:
            if line in seen:
                raise ValueError(f"Duplicate manager heading: {line}")
            seen.add(line)
            section = line
        elif ref := _REFERENCE.fullmatch(line):
            if (count := counter_value(ref[1], line)) is not None:
                add(cast(dict, manager), "ref_count", count, line)
        else:
            _manager_field(manager, section, line)
    if "name" in manager:
        manager["name"] = canonical_interface_name(manager["name"], os=OS.CISCO_IOSXE)
        if manager["name"] != name:
            raise ValueError(f"Unexpected Interface Name: {manager['name']}")
    if not manager:
        raise ValueError("Missing Interface Manager data")
    return manager


def _numeric_fields(entry: dict, line: str) -> bool:
    if rate := _RATE.fullmatch(line):
        interval, direction, bps, pps = rate.groups()
        for suffix, raw in (("interval_minutes", interval), ("bps", bps), ("pps", pps)):
            if (value := counter_value(raw, line)) is not None:
                add(entry, f"{direction}_rate_{suffix}", value, line)
    elif mtu := _MTU.fullmatch(line):
        for key, raw in zip(
            ("mtu_bytes", "bandwidth_kbps", "delay_usec"), mtu.groups(), strict=True
        ):
            if (value := counter_value(raw, line)) is not None:
                add(entry, key, value, line)
    elif keepalive := _KEEPALIVE.fullmatch(line):
        if keepalive[1] and (value := counter_value(keepalive[1], line)) is not None:
            add(entry, "keepalive_seconds", value, line)
    else:
        return False
    return True


def _queue(entry: dict, line: str) -> bool:
    if match := _INPUT.fullmatch(line):
        key, names = "input_queue", ("size", "max", "drops", "flushes")
        if (drops := counter_value(match[5], line)) is not None:
            add(entry, "total_output_drops", drops, line)
    elif match := _OUTPUT.fullmatch(line):
        key, names = "output_queue", ("size", "max")
    else:
        return False
    fields = {
        name: int(match[i])
        for i, name in enumerate(names, 1)
        if not is_placeholder(match[i])
    }
    if fields:
        add(entry, key, fields, line)
    return True


def _link_fields(line: str) -> dict:
    fields: dict = {}
    if match := _HARDWARE.fullmatch(line):
        fields.update(hardware=match[1], address=match[2], bia=match[3])
    elif match := _MEDIA.fullmatch(line):
        fields.update(duplex=match[1], speed=match[2], media_type=match[3])
    elif match := _LOADS.fullmatch(line):
        fields.update(reliability=match[1], txload=match[2], rxload=match[3])
    elif match := _ENCAP.fullmatch(line):
        fields["encapsulation"] = match[1]
        if match[2]:
            fields["loopback_set"] = {"not set": False, "set": True}.get(
                match[2], match[2]
            )
    elif line.startswith(
        ("input flow-control ", "ARP type:", "Last ", "Queueing strategy:")
    ):
        _try_parse_line(line, fields)
    return fields


def _interface_field(entry: dict, line: str) -> None:
    if _numeric_fields(entry, line) or _queue(entry, line):
        return
    if fields := _link_fields(line):
        for key, value in fields.items():
            if key not in PlatformInterface.__annotations__:
                raise ValueError(f"Unexpected interface field: {line}")
            if value is not None and not is_placeholder(str(value)):
                add(entry, key, value, line)
        return
    for pattern, counters in _COUNTERS:
        if match := pattern.fullmatch(line):
            for index, name in counters:
                if (
                    match[index]
                    and (count := counter_value(match[index], line)) is not None
                ):
                    add(entry.setdefault("counters", {}), name, count, line)
            return
    raise ValueError(f"Invalid interface data: {line}")


def _interface(lines: list[str]) -> tuple[str, PlatformInterface]:
    if len(lines) > 1 and INTERFACE_NAME_RE.fullmatch(lines[0]):
        lines[:2] = [" ".join(lines[:2])]
    if not lines or not (match := _STATUS.fullmatch(lines[0])):
        raise ValueError(f"Expected interface: {lines[:1]}")
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    entry = PlatformInterface()
    for key, value in zip(
        ("status", "line_protocol", "line_protocol_reason"),
        match.groups()[1:],
        strict=True,
    ):
        if value and not is_placeholder(value):
            cast(dict, entry)[key] = value
    for line in lines[1:]:
        _interface_field(cast(dict, entry), line)
    return name, entry


@register(
    OS.CISCO_IOSXE,
    rf"show interface (?P<interface>{INTERFACE_ARGUMENT}) platform",
    doc_template="show interface <interface> platform",
)
class ShowInterfacePlatformParser(
    BaseParser[ShowInterfacePlatformResult, "ShowInterfacePlatformResultWithNulls"]
):
    """Parse show interface <interface> platform."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacePlatformResult:
        """Extract the reported values."""
        sections: dict[str, list[str]] = {"interface": []}
        current = sections["interface"]
        for raw in cli_lines(output, aligned=True):
            line = raw.strip()
            if match := _SECTION.fullmatch(line):
                current = []
                add(sections, match[1], current, line)
            else:
                current.append(raw if current is sections.get("controller") else line)
        name, entry = _interface(sections["interface"])
        if "controller" in sections:
            entry["controller"] = _controller(sections["controller"], name)
        if "Manager" in sections:
            entry["manager"] = _manager(sections["Manager"], name)
        return ShowInterfacePlatformResult(interfaces={name: entry})
