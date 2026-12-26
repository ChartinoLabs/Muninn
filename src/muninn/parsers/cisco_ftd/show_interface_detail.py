"""Parser for 'show interface detail' command on Cisco ASA and FTD."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.cisco_asa._traffic_rates import RateWindows, add_rate
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_interface_detail import (
        ShowAsaInterfaceResultWithNulls,
        ShowInterfaceDetailResultWithNulls,
    )


class TrafficStatistics(TypedDict, total=False):
    """Logical counters from the Traffic Statistics section."""

    packets_input: int
    bytes_input: int
    packets_output: int
    bytes_output: int
    packets_dropped: int


class InterfaceEntry(TypedDict):
    """Schema for a single FTD interface entry."""

    nameif: NotRequired[str]
    status: NotRequired[str]
    line_protocol: NotRequired[str]
    hardware: NotRequired[str]
    bandwidth_kbps: NotRequired[int]
    mac_address: NotRequired[str]
    mtu: NotRequired[int]
    ip_address: NotRequired[str]
    subnet_mask: NotRequired[str]
    vlan_id: NotRequired[int]
    description: NotRequired[str]
    packets_input: NotRequired[int]
    bytes_input: NotRequired[int]
    packets_output: NotRequired[int]
    bytes_output: NotRequired[int]
    traffic_statistics: NotRequired[TrafficStatistics]
    input_errors: NotRequired[int]
    output_errors: NotRequired[int]


class ShowInterfaceDetailResult(TypedDict):
    """Schema for 'show interface detail' parsed output."""

    interfaces: dict[InterfaceName, InterfaceEntry]


class AsaTraffic(TrafficStatistics):
    """Logical interface statistics and rate windows."""

    nameif: str
    rates: NotRequired[RateWindows]


class Queue(TypedDict, total=False):
    """Depth in packets or available hardware blocks."""

    hardware_blocks_free_current: int
    hardware_blocks_free_low: int
    hardware_packets_current: int
    hardware_packets_max: int
    software_packets_current: int
    software_packets_max: int


class QueueStats(TypedDict, total=False):
    """Statistics for a receive or transmit queue."""

    packets: int
    bytes: int
    overrun: NotRequired[int]
    underruns: NotRequired[int]
    blocks_free_current: NotRequired[int]
    blocks_free_low: NotRequired[int]
    used_by: NotRequired[str]


class Tunnel(TypedDict, total=False):
    """Virtual tunnel endpoints and mode."""

    source_interface: str
    source_ip_address: str
    destination_ip_address: str
    mode: str
    ipsec_profile: str


class ControlPoint(TypedDict, total=False):
    """Control point interface and VLAN state."""

    interface_number: int
    config_status: str
    state: str
    vlan: str
    vlan_config_status: str
    vlan_state: str


Direction = Annotated[str, SchemaDoc("Queue direction, RX or TX.")]
QueueId = Annotated[str, SchemaDoc("Queue number as printed.")]
MemberStatus = Annotated[str, SchemaDoc("Channel member status.")]
CounterName = Annotated[str, SchemaDoc("Physical interface counter label.")]


class AsaInterface(TypedDict):
    """Physical interface properties, counters, and logical statistics."""

    nameif: NotRequired[str]
    status: NotRequired[str]
    line_protocol: NotRequired[str]
    hardware: NotRequired[str]
    bandwidth_mbps: NotRequired[int]
    delay_usec: NotRequired[int]
    duplex: NotRequired[str]
    speed: NotRequired[str]
    input_flow_control: NotRequired[str]
    output_flow_control: NotRequired[str]
    mac_address: NotRequired[str]
    mtu: NotRequired[int]
    ip_address: NotRequired[str]
    subnet_mask: NotRequired[str]
    vlan_id: NotRequired[int]
    description: NotRequired[str]
    availability: NotRequired[str]
    member_of: NotRequired[str]
    member_status: NotRequired[str]
    members: NotRequired[dict[MemberStatus, list[str]]]
    packets_input: NotRequired[int]
    bytes_input: NotRequired[int]
    packets_output: NotRequired[int]
    bytes_output: NotRequired[int]
    input_errors: NotRequired[int]
    output_errors: NotRequired[int]
    counters: NotRequired[dict[CounterName, int]]
    input_queue: NotRequired[Queue]
    output_queue: NotRequired[Queue]
    queue_stats: NotRequired[dict[Direction, dict[QueueId, QueueStats]]]
    traffic_statistics: NotRequired[AsaTraffic]
    management_only: NotRequired[bool]
    blocked_packets: NotRequired[int]
    port_type: NotRequired[str]
    connected_to: NotRequired[str]
    connected_port_type: NotRequired[str]
    tunnel: NotRequired[Tunnel]
    control_point: NotRequired[ControlPoint]


class ShowAsaInterfaceResult(TypedDict):
    """ASA interface summary, normal, or detailed report."""

    interfaces: dict[InterfaceName, AsaInterface]


_HEADER = re.compile(
    r'Interface\s+(?:(\S+)\s+)?"([^"]*)", is (.+?), line protocol is (.+)'
)
_HARDWARE = re.compile(
    rf"Hardware is ([^,]*?)(?:, BW (?:({NUMBER}) Mbps|Unknown "
    rf"Speed-Capability))?(?:, DLY ({NUMBER}) usec)?"
)
_PROPERTIES = (
    (
        r"Input flow control is (.+), output flow control is (.+)",
        ("input_flow_control", "output_flow_control"),
    ),
    (r"Description: (.+)", ("description",)),
    (r"(.+) member of (\S+)", ("member_status", "member_of")),
    (
        r"(Available (?:but not configured .*|for allocation to a context))",
        ("availability",),
    ),
    (rf"VLAN identifier ({NUMBER})", ("vlan_id",)),
    (rf"MAC address ({MAC_ADDRESS}|N/A), MTU ({NUMBER})", ("mac_address", "mtu")),
    (
        rf"IP address ({IPV4_ADDRESS}), subnet mask ({IPV4_ADDRESS})",
        ("ip_address", "subnet_mask"),
    ),
    (r"This interface, a (.+), is connected", ("port_type",)),
    (r"with (\S+), a (.+)\.", ("connected_to", "connected_port_type")),
    (r"([^,]*[Dd]uplex[^,]*), (.+)", ("duplex", "speed")),
)
_CONTROL = (
    (rf"Interface number is ({NUMBER})", ("interface_number",)),
    (r"Interface config status is (.+)", ("config_status",)),
    (r"Interface state is (.+)", ("state",)),
    (r"Control Point (\S+) States:", ("vlan",)),
    (r"Interface vlan config status is (.+)", ("vlan_config_status",)),
    (r"Interface vlan state is (.+)", ("vlan_state",)),
)
_TUNNEL = (
    (
        rf"Source interface: (.+?)\s+IP address: ({IPV4_ADDRESS})",
        ("source_interface", "source_ip_address"),
    ),
    (rf"Destination IP address: ({IPV4_ADDRESS})", ("destination_ip_address",)),
    (r"Mode: (.+?)\s+IPsec profile: (.+)", ("mode", "ipsec_profile")),
)
_COUNTERS = {
    "broadcasts",
    "runts",
    "giants",
    "input errors",
    "CRC",
    "frame",
    "overrun",
    "ignored",
    "abort",
    "pause input",
    "resume input",
    "pause output",
    "resume output",
    "pause/resume input",
    "pause/resume output",
    "L2 decode drops",
    "demux drops",
    "output decode drops",
    "switch ingress policy drops",
    "output errors",
    "collisions",
    "interface resets",
    "babbles",
    "late collisions",
    "deferred",
    "lost carrier",
    "no carrier",
    "rate limit drops",
    "switch egress policy drops",
    "input reset drops",
    "output reset drops",
    "backplane ingress drops",
    "backplane egress drops",
    "IPv4 packets originated from management network",
    "IPv6 packets originated from management network",
    "IPv4 packets destined to management network",
    "IPv6 packets destined to management network",
}
_QUEUE = re.compile(
    rf"(RX|TX)\[(\d+)\]: ({NUMBER}) packets, ({NUMBER}) bytes, "
    rf"({NUMBER}) (overrun|underruns)"
)
_PACKETS = re.compile(
    rf"({NUMBER}) packets (input|output), ({NUMBER}) bytes"
    rf"(?:, ({NUMBER}) (no buffer|underruns?))?"
)


def _put(entry: dict, key: str, value: object, line: str) -> None:
    if key in entry:
        raise ValueError(f"Repeated interface field: {line}")
    entry[key] = value


def _fields(
    entry: dict, line: str, patterns: tuple[tuple[str, tuple[str, ...]], ...], os: OS
) -> bool:
    for pattern, keys in patterns:
        if m := re.fullmatch(pattern, line):
            for key, value in zip(keys, m.groups(), strict=True):
                if is_unset(value) or value == "Not defined":
                    continue
                if key in {"source_interface", "vlan", "member_of", "connected_to"}:
                    value = canonical_interface_name(value, os=os)
                numeric = key in {"vlan_id", "mtu", "interface_number"}
                _put(entry, key, int(value) if numeric else value, line)
            return True
    return False


def _hardware(entry: dict, line: str, os: OS) -> None:
    # Virtual ports can print a MAC or availability on the hardware line.
    chunks = re.split(r"\s{2,}(?=MAC address|Available )", line)
    m = _HARDWARE.fullmatch(chunks[0])
    if not m:
        raise ValueError(f"Invalid hardware: {line}")
    if m[1]:
        _put(entry, "hardware", m[1], line)
    for key, value in counters(("bandwidth_mbps", "delay_usec"), m[2], m[3]).items():
        _put(entry, key, value, line)
    for chunk in chunks[1:]:
        if not _fields(entry, chunk, _PROPERTIES, os):
            raise ValueError(f"Invalid hardware property: {line}")


def _queue_depth(entry: dict, line: str) -> bool:
    if m := re.fullmatch(
        r"(input|output) queue \(blocks free curr/low\): "
        rf"hardware \(({NUMBER})/({NUMBER})\)",
        line,
    ):
        depth = counters(
            ("hardware_blocks_free_current", "hardware_blocks_free_low"), m[2], m[3]
        )
    elif m := re.fullmatch(
        r"(input|output) queue \(curr/max packets\): "
        rf"hardware \(({NUMBER})/({NUMBER})\) software \(({NUMBER})/({NUMBER})\)",
        line,
    ):
        depth = counters(
            (
                "hardware_packets_current",
                "hardware_packets_max",
                "software_packets_current",
                "software_packets_max",
            ),
            m[2],
            m[3],
            m[4],
            m[5],
        )
    else:
        return False
    _put(entry, m[1] + "_queue", depth, line)
    return True


def _counter(entry: dict, line: str) -> None:
    for part in line.removeprefix("Received ").split(", "):
        m = re.fullmatch(rf"({NUMBER}) (.+)", part)
        if not m or m[2] not in _COUNTERS:
            raise ValueError(f"Invalid interface counter: {line}")
        if is_unset(m[1]):
            continue
        if m[2] in {"input errors", "output errors"}:
            _put(entry, m[2].replace(" ", "_"), int(m[1]), line)
        else:
            _put(entry.setdefault("counters", {}), m[2], int(m[1]), line)


def _statistics(entry: dict, line: str) -> None:
    if m := _PACKETS.fullmatch(line):
        _packets(entry, m, line)
    elif (
        m := re.fullmatch(rf"({NUMBER}) packets dropped", line)
    ) and "traffic_statistics" in entry:
        if not is_unset(m[1]):
            _put(entry["traffic_statistics"], "packets_dropped", int(m[1]), line)
    elif " minute " in line and "traffic_statistics" in entry:
        add_rate(entry["traffic_statistics"].setdefault("rates", {}), line)
    elif m := re.fullmatch(
        rf"Management-only interface\. Blocked ({NUMBER}) through-the-device packets",
        line,
    ):
        _put(entry, "management_only", True, line)
        if not is_unset(m[1]):
            entry["blocked_packets"] = int(m[1])
    else:
        _counter(entry, line)


def _packets(entry: dict, m: re.Match[str], line: str) -> None:
    target = entry if m[4] else entry.get("traffic_statistics")
    if target is None:
        raise ValueError(f"Missing traffic heading: {line}")
    for key, value in counters(
        ("packets_" + m[2], "bytes_" + m[2]), m[1], m[3]
    ).items():
        _put(target, key, value, line)
    if m[4] and not is_unset(m[4]):
        _put(entry.setdefault("counters", {}), m[5], int(m[4]), line)


def _queue_row(entry: dict, queue: dict | None, line: str, os: OS) -> dict:
    if m := _QUEUE.fullmatch(line):
        queues = entry.setdefault("queue_stats", {}).setdefault(m[1], {})
        queue = counters(("packets", "bytes", m[6]), m[3], m[4], m[5])
        _put(queues, m[2], queue, line)
    elif queue is not None and (
        m := re.fullmatch(rf"Blocks free curr/low: ({NUMBER})/({NUMBER})", line)
    ):
        for key, value in counters(
            ("blocks_free_current", "blocks_free_low"), m[1], m[2]
        ).items():
            _put(queue, key, value, line)
    elif queue is not None and (m := re.fullmatch(r"Used by (\S+)", line)):
        _put(queue, "used_by", canonical_interface_name(m[1], os=os), line)
    else:
        raise ValueError(f"Invalid queue statistic: {line}")
    return queue


def _property(entry: dict, line: str, os: OS) -> None:
    if line.startswith("Hardware is "):
        _hardware(entry, line, os)
    elif m := re.fullmatch(r'Traffic Statistics for "(.+)":', line):
        _put(entry, "traffic_statistics", {"nameif": m[1]}, line)
    elif line in {
        "IP address unassigned",
        "Queue Stats:",
        "Topology Information:",
        "Members in this channel:",
    }:
        return
    elif line == "Control Point Interface States:":
        _put(entry, "control_point", {}, line)
    elif line == "Tunnel Interface Information:":
        _put(entry, "tunnel", {}, line)
    elif _fields(entry, line, _PROPERTIES, os) or _queue_depth(entry, line):
        return
    else:
        _section(entry, line, os)


def _section(entry: dict, line: str, os: OS) -> None:
    if "control_point" in entry and _fields(entry["control_point"], line, _CONTROL, os):
        return
    if "tunnel" in entry and _fields(entry["tunnel"], line, _TUNNEL, os):
        return
    if m := re.fullmatch(r"(\S+):\s+((?:[A-Za-z]+\d+/\d+\s*)+)", line):
        members = [canonical_interface_name(n, os=os) for n in m[2].split()]
        _put(entry.setdefault("members", {}), m[1], members, line)
        return
    _statistics(entry, line)


# --- Interface header line ---
_INTF_HEADER_RE = re.compile(
    r'^Interface\s+(\S+)\s+"([^"]*)",\s+is\s+(.+?),\s+line protocol is\s+(\S+)\s*$'
)

# --- Hardware / BW (with BW in Mbps) ---
_HW_BW_RE = re.compile(r"^\s*Hardware is\s+(.*?),\s+BW\s+(\d+)\s+Mbps")
_HW_NOBW_RE = re.compile(r"^\s*Hardware is\s+(.+?)(?:,|\s*$)")

# --- MAC and MTU ---
_MAC_MTU_RE = re.compile(r"^\s*MAC address\s+([0-9a-f.]+),\s+MTU\s+(\d+)\s*$")
_MAC_NOMTU_RE = re.compile(r"^\s*MAC address\s+([0-9a-f.]+),\s+MTU\s+not set\s*$")

# --- IP address ---
_IP_ADDR_RE = re.compile(
    r"^\s*IP address\s+(\d+\.\d+\.\d+\.\d+),\s+subnet mask\s+(\d+\.\d+\.\d+\.\d+)\s*$"
)

# --- VLAN identifier ---
_VLAN_RE = re.compile(r"^\s*VLAN identifier\s+(\d+)\s*$")

# --- Description ---
_DESC_RE = re.compile(r"^\s*Description:\s+(.+?)\s*$")

# --- Data-plane counters (raw format) ---
_RAW_INPUT_RE = re.compile(
    r"^\s*(\d+)\s+packets input,\s+(\d+)\s+bytes,\s+\d+\s+no buffer\s*$"
)
_RAW_OUTPUT_RE = re.compile(
    r"^\s*(\d+)\s+packets output,\s+(\d+)\s+bytes,\s+\d+\s+underruns?\s*$"
)
_RAW_INPUT_ERRORS_RE = re.compile(r"^\s*(\d+)\s+input errors,")
_RAW_OUTPUT_ERRORS_RE = re.compile(r"^\s*(\d+)\s+output errors,")

# --- Traffic Statistics counters (logical interface format) ---
_TRAFFIC_INPUT_RE = re.compile(r"^\s*(\d+)\s+packets input,\s+(\d+)\s+bytes\s*$")
_TRAFFIC_OUTPUT_RE = re.compile(r"^\s*(\d+)\s+packets output,\s+(\d+)\s+bytes\s*$")
_TRAFFIC_DROPPED_RE = re.compile(r"^\s*(\d+)\s+packets dropped\s*$")


def _split_interface_blocks(output: str, os: OS) -> list[tuple[str, str, list[str]]]:
    """Split output into per-interface blocks based on header lines.

    Returns:
        List of (interface_name, nameif, lines) tuples.
    """
    blocks: list[tuple[str, str, list[str]]] = []
    current_name: str | None = None
    current_nameif: str = ""
    current_lines: list[str] = []

    asa = os is OS.CISCO_ASA
    header = _HEADER if asa else _INTF_HEADER_RE
    rows = iter(cli_lines(output) if asa else output.splitlines())
    for line in rows:
        if asa and re.fullmatch(r'Interface [^\s"]+', line):
            line += " " + next(rows, "")
        m = header.fullmatch(line)
        if m:
            if current_name is not None:
                blocks.append((current_name, current_nameif, current_lines))
            current_name = m.group(1) or m.group(2)
            current_nameif = m.group(2)
            current_lines = [line]
        elif current_name is not None:
            current_lines.append(line)
        elif asa:
            raise ValueError(f"Missing interface header: {line}")

    if current_name is not None:
        blocks.append((current_name, current_nameif, current_lines))

    return blocks


def _parse_header(line: str, header: re.Pattern[str]) -> dict:
    """Parse the interface header line for status and protocol."""
    m = header.fullmatch(line)
    if not m:
        return {}
    return {
        "status": m.group(3).strip(),
        "line_protocol": m.group(4).strip(),
    }


def _parse_hardware_line(line: str, entry: dict) -> bool:
    """Parse hardware type and bandwidth from a line."""
    m = _HW_BW_RE.match(line)
    if m:
        hw = m.group(1).strip()
        if hw:
            entry["hardware"] = hw
        entry["bandwidth_kbps"] = int(m.group(2)) * 1000
        return True

    m = _HW_NOBW_RE.match(line)
    if m and "Hardware is" in line and "hardware" not in entry:
        hw = m.group(1).strip()
        if hw:
            entry["hardware"] = hw
        return True

    return False


def _parse_addressing_line(line: str, entry: dict) -> bool:
    """Parse MAC, MTU, IP, VLAN, and description from a line."""
    m = _MAC_MTU_RE.match(line)
    if m:
        entry["mac_address"] = m.group(1)
        entry["mtu"] = int(m.group(2))
        return True

    m = _MAC_NOMTU_RE.match(line)
    if m:
        entry["mac_address"] = m.group(1)
        return True

    m = _IP_ADDR_RE.match(line)
    if m:
        entry["ip_address"] = m.group(1)
        entry["subnet_mask"] = m.group(2)
        return True

    m = _VLAN_RE.match(line)
    if m:
        entry["vlan_id"] = int(m.group(1))
        return True

    m = _DESC_RE.match(line)
    if m:
        entry["description"] = m.group(1)
        return True

    return False


def _parse_properties(lines: list[str], entry: dict) -> None:
    """Parse hardware, MAC, MTU, IP, VLAN, and description from block lines."""
    for line in lines:
        if _parse_hardware_line(line, entry):
            continue
        _parse_addressing_line(line, entry)


def _parse_traffic_stats_line(line: str, entry: dict) -> bool:
    """Parse a single Traffic Statistics line (logical interface format)."""
    m = _TRAFFIC_INPUT_RE.match(line)
    if m:
        entry["packets_input"] = int(m.group(1))
        entry["bytes_input"] = int(m.group(2))
        return True

    m = _TRAFFIC_OUTPUT_RE.match(line)
    if m:
        entry["packets_output"] = int(m.group(1))
        entry["bytes_output"] = int(m.group(2))
        return True

    m = _TRAFFIC_DROPPED_RE.match(line)
    if m:
        entry["packets_dropped"] = int(m.group(1))
        return True

    return False


def _parse_raw_counter_line(line: str, entry: dict) -> bool:
    """Parse a single data-plane raw counter line."""
    m = _RAW_INPUT_RE.match(line)
    if m:
        entry["packets_input"] = int(m.group(1))
        entry["bytes_input"] = int(m.group(2))
        return True

    m = _RAW_OUTPUT_RE.match(line)
    if m:
        entry["packets_output"] = int(m.group(1))
        entry["bytes_output"] = int(m.group(2))
        return True

    m = _RAW_INPUT_ERRORS_RE.match(line)
    if m:
        entry["input_errors"] = int(m.group(1))
        return True

    m = _RAW_OUTPUT_ERRORS_RE.match(line)
    if m:
        entry["output_errors"] = int(m.group(1))
        return True

    return False


def _parse_counters(lines: list[str], entry: dict) -> None:
    """Parse traffic counters from interface block lines.

    Handles two formats:
    - Data-plane raw counters (packets input, N bytes, N no buffer)
    - Logical interface Traffic Statistics (packets input, N bytes)
    """
    traffic: dict[str, int] = {}
    in_traffic_stats = False

    for line in lines:
        if "Traffic Statistics for" in line:
            in_traffic_stats = True
            continue

        if in_traffic_stats:
            if _parse_traffic_stats_line(line, traffic):
                continue
            if "Control Point" in line:
                in_traffic_stats = False
        else:
            _parse_raw_counter_line(line, entry)
    if traffic:
        entry["traffic_statistics"] = traffic


def _parse_block(name: str, nameif: str, lines: list[str]) -> InterfaceEntry:
    """Parse a single interface block into an InterfaceEntry."""
    entry: dict = _parse_header(lines[0], _INTF_HEADER_RE)

    if nameif:
        entry["nameif"] = nameif

    _parse_properties(lines, entry)
    _parse_counters(lines, entry)

    return InterfaceEntry(**entry)


def _interfaces(output: str, os: OS) -> dict:
    entries: dict = {}
    for name, nameif, lines in _split_interface_blocks(output, os):
        if os is OS.CISCO_FTD:
            entries[name] = _parse_block(name, nameif, lines)
            continue
        name = canonical_interface_name(name, os=os)
        entry = {
            key: value
            for key, value in _parse_header(lines[0], _HEADER).items()
            if not is_unset(value)
        }
        if not is_unset(nameif):
            entry["nameif"] = nameif
        _put(entries, name, entry, lines[0])
        queue = None
        for line in lines[1:]:
            if line.startswith(("RX[", "TX[", "Blocks free ", "Used by ")):
                queue = _queue_row(entry, queue, line, os)
            else:
                _property(entry, line, os)
    if not entries:
        raise ValueError("No interfaces found")
    return entries


@register(OS.CISCO_FTD, "show interface detail")
class ShowInterfaceDetailParser(
    BaseParser[ShowInterfaceDetailResult, "ShowInterfaceDetailResultWithNulls"]
):
    """FTD interface details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceDetailResult:
        """Read the shared interface report with the original FTD schema."""
        return {"interfaces": _interfaces(output, cls.os)}


@register(OS.CISCO_ASA, "show interface summary")
@register(OS.CISCO_ASA, "show interface")
@register(OS.CISCO_ASA, "show interface detail")
class ShowAsaInterfaceParser(
    BaseParser[ShowAsaInterfaceResult, "ShowAsaInterfaceResultWithNulls"]
):
    """ASA interfaces, including summary and detailed variants."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowAsaInterfaceResult:
        """Keep ASA counters, queues, and rate windows."""
        return {"interfaces": _interfaces(output, cls.os)}
