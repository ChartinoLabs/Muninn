"""Parse Huawei VRP 'display interface' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._trunk_ports import TrunkPort, add_port
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    insert,
    interface,
    lines,
    port_name,
)
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_interface import (
        DisplayInterfaceResultWithNulls,
    )

Interval = Annotated[
    str, SchemaDoc("Sampling interval as printed, such as Last 300 seconds.")
]
Counter = Annotated[str, SchemaDoc("Traffic counter label as printed.")]
Protocol = Annotated[str, SchemaDoc("PPP control protocol name.")]


class Rate(TypedDict, total=False):
    """Traffic rate over a single sampling interval."""

    interval_seconds: int
    period: str
    bytes_per_second: int
    bits_per_second: int
    packets_per_second: int


class Traffic(TypedDict, total=False):
    """Traffic for one direction, including media-specific counters."""

    rates: dict[Interval, Rate]
    peak_bits_per_second: int
    peak_record_time: str
    packets: int
    bytes: int
    counters: dict[Counter, int]
    bandwidth_utilization_percent: float
    bandwidth_utilization_threshold_percent: float


class Interface(TypedDict, total=False):
    """State, configuration and measurements for one VRP interface."""

    current_state: str
    line_protocol: str
    description: str
    last_line_protocol_up_time: str
    last_physical_up_time: str
    last_physical_down_time: str
    current_system_time: str
    port_type: str
    link_type: str
    pvid: int
    tpid: str
    maximum_frame_length: int
    mtu: int
    hold_timer_seconds: int
    internet_protocol_processing: str
    internet_address: str
    address_assignment: str
    frame_format: str
    hardware_address: str
    physical: str
    port_phy_type: str
    port_mode: str
    current_work_mode: str
    transceiver: str
    speed: int | str
    loopback: str
    duplex: str
    negotiation: str
    mdi: str
    clock: str
    flow_control: str
    modem_state: str
    model: str
    current_network_connection: str
    current_rssi_dbm: int
    current_sinr_db: int
    sinr_quality: str
    link_layer_protocol: str
    control_protocols: dict[Protocol, str]
    bound_to: str
    fcs_error_packets: int
    address_error_packets: int
    control_field_control_error_packets: int
    encapsulation: str
    tunnel_source: str
    tunnel_source_interface: str
    tunnel_destination: str
    tunnel_protocol_transport: str
    tunnel_key: str
    keepalive: str
    checksumming_of_packets: str
    hash_arithmetic: str
    maximal_bw: str
    current_bw: str
    ports: dict[InterfaceName, TrunkPort]
    number_of_ports: int
    number_of_up_ports: int
    input: Traffic
    output: Traffic


class DisplayInterfaceResult(TypedDict):
    """Detailed reports by interface, including bound dialer channels."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = re.compile(r"(\S+) current state\s*:\s*(.+?)\s*,?")
_RATE = re.compile(
    r"((?:(Last|Realtime) )?(\d+) seconds) (input|output) rate:?\s+"
    r"(?:(\S+) bytes/sec,?\s+)?(\S+) bits/sec,?\s+(\S+) packets/sec"
)
_PEAK = re.compile(r"(Input|Output) peak rate (\S+) bits/sec,\s*Record time:\s*(.+)")
_UTIL = re.compile(r"(Input|Output) bandwidth utilization( threshold)?\s*:\s*(\S+)")
_TOTAL = re.compile(r"(Input|Output):\s*(?:(\S+) packets,\s*)?(\S+) bytes", re.I)
_DIALER = re.compile(r"(Input|Output) packets:\s*(\S+),\s*(\S+) bytes")
_TUNNEL = re.compile(r"(\S+) packets (input|output),\s*(\S+) bytes")


def _number(value: str, line: str) -> int:
    if not re.fullmatch(r"-?\d+", value):
        raise ValueError(f"Invalid number: {line}")
    return int(value)


def _traffic(entry: Interface, direction: str) -> Traffic:
    if direction.lower() == "input":
        return entry.setdefault("input", {})
    return entry.setdefault("output", {})


def _measurement(entry: Interface, line: str) -> bool:
    if rate := _RATE.fullmatch(line):
        interval, period, seconds, direction, byte, bits, packets = rate.groups()
        sample = Rate(interval_seconds=int(seconds))
        if period:
            sample["period"] = period
        if populated(byte):
            sample["bytes_per_second"] = _number(byte, line)
        if populated(bits):
            sample["bits_per_second"] = _number(bits, line)
        if populated(packets):
            sample["packets_per_second"] = _number(packets, line)
        insert(
            _traffic(entry, direction).setdefault("rates", {}), interval, sample, line
        )
    elif peak := _PEAK.fullmatch(line):
        traffic = _traffic(entry, peak[1])
        if populated(peak[2]):
            insert(
                cast(dict, traffic),
                "peak_bits_per_second",
                _number(peak[2], line),
                line,
            )
        if populated(peak[3]):
            insert(cast(dict, traffic), "peak_record_time", peak[3], line)
    elif util := _UTIL.fullmatch(line):
        _utilization(entry, util)
    else:
        return False
    return True


def _utilization(entry: Interface, match: re.Match[str]) -> None:
    direction, threshold, value = match.groups()
    if not populated(value.removesuffix("%")):
        return
    if not re.fullmatch(r"\d+(?:\.\d+)?%", value):
        raise ValueError(f"Invalid utilization: {match[0]}")
    key = (
        "bandwidth_utilization_threshold_percent"
        if threshold
        else "bandwidth_utilization_percent"
    )
    insert(cast(dict, _traffic(entry, direction)), key, float(value[:-1]), match[0])


def _totals(entry: Interface, line: str) -> Traffic | None:
    if match := _TOTAL.fullmatch(line) or _DIALER.fullmatch(line):
        direction, packets, size = match.groups()
    elif match := _TUNNEL.fullmatch(line):
        packets, direction, size = match.groups()
    else:
        return None
    traffic = _traffic(entry, direction)
    if populated(packets):
        insert(cast(dict, traffic), "packets", _number(packets, line), line)
    if populated(size):
        insert(cast(dict, traffic), "bytes", _number(size, line), line)
    return traffic


def _counters(traffic: Traffic, line: str) -> None:
    # Ethernet and radio counters are label-first. Logical interfaces
    # put the number first, sometimes with the direction before the label.
    for part in line.split(","):
        if match := re.fullmatch(r"([A-Za-z][\w ]*):\s*(\S+)", part.strip()):
            label, value = match.groups()
        elif match := re.fullmatch(
            r"(\S+)\s+(?:(?:input|output) )?(\w+)", part.strip()
        ):
            value, label = match.groups()
        else:
            raise ValueError(f"Invalid counter row: {line}")
        if populated(value):
            insert(
                traffic.setdefault("counters", {}), label, _number(value, line), line
            )


# Each pattern consumes a whole line or one comma-delimited port setting.
_DETAILS = (
    re.compile(r"Line protocol current state\s*:\s*(?P<line_protocol>.+)"),
    re.compile(r"Description:\s*(?P<description>.*)"),
    re.compile(r"Last line protocol up time\s*:\s*(?P<last_line_protocol_up_time>.+)"),
    re.compile(r"Last physical up time\s*:\s*(?P<last_physical_up_time>.+)"),
    re.compile(r"Last physical down time\s*:\s*(?P<last_physical_down_time>.+)"),
    re.compile(r"Current system time:\s*(?P<current_system_time>.+)"),
    re.compile(
        r"Internet protocol processing\s*:\s*(?P<internet_protocol_processing>.+)"
    ),
    re.compile(
        r"Internet Address is (?:(?P<address_assignment>.+),\s*)?"
        r"(?P<internet_address>\S+)"
    ),
    re.compile(
        r"IP Sending Frames' Format is (?P<frame_format>\S+), "
        r"Hardware address is (?P<hardware_address>\S+)"
    ),
    re.compile(r"Physical is (?P<physical>.+)"),
    re.compile(r"Modem State:\s*(?P<modem_state>.+)"),
    re.compile(r"Model = (?P<model>.+)"),
    re.compile(r"Current Network Connection = (?P<current_network_connection>.+)"),
    re.compile(r"Current RSSI = (?P<current_rssi_dbm>\S+) dBm"),
    re.compile(r"Current SINR = (?P<current_sinr_db>\S+) dB \((?P<sinr_quality>.+)\)"),
    re.compile(r"Link layer protocol is (?P<link_layer_protocol>.+)"),
    re.compile(r"Bound to (?P<bound_to>\S+):"),
    re.compile(r"FCS error packets:\s*(?P<fcs_error_packets>\S+)"),
    re.compile(r"Address error packets:\s*(?P<address_error_packets>\S+)"),
    re.compile(
        r"Control field control error packets:\s*"
        r"(?P<control_field_control_error_packets>\S+)"
    ),
    re.compile(r"Encapsulation is (?P<encapsulation>\S+), loopback (?P<loopback>.+)"),
    re.compile(
        r"Tunnel source (?P<tunnel_source>\S+) "
        r"\((?P<tunnel_source_interface>\S+)\), "
        r"destination (?P<tunnel_destination>\S+)"
    ),
    re.compile(
        r"Tunnel protocol/transport (?P<tunnel_protocol_transport>\S+), "
        r"key (?P<tunnel_key>.+)"
    ),
    re.compile(r"keepalive (?P<keepalive>.+)"),
    re.compile(r"Checksumming of packets (?P<checksumming_of_packets>.+)"),
    re.compile(r"The Number of Ports in Trunk\s*:\s*(?P<number_of_ports>\S+)"),
    re.compile(r"The Number of UP Ports in Trunk\s*:\s*(?P<number_of_up_ports>\S+)"),
)
_PORT = (
    re.compile(r"(?P<port_type>\S+ Port)"),
    re.compile(r"Link-type\s*:\s*(?P<link_type>.+)"),
    re.compile(r"PVID\s*:\s*(?P<pvid>\S+)"),
    re.compile(r"TPID\s*:\s*(?P<tpid>\S+)"),
    re.compile(r"The Maximum Frame Length is (?P<maximum_frame_length>\S+)"),
    re.compile(r"The (?:Maximum Transmit Unit|MTU) is (?P<mtu>\S+)"),
    re.compile(r"Hold timer is (?P<hold_timer_seconds>\S+)\(sec\)"),
    re.compile(r"Port PHY type\s*:\s*(?P<port_phy_type>.+)"),
    re.compile(r"Port Mode:\s*(?P<port_mode>.+)"),
    re.compile(r"Current Work Mode:\s*(?P<current_work_mode>.+)"),
    re.compile(r"Transceiver:\s*(?P<transceiver>.+)"),
    re.compile(r"Speed\s*:\s*(?P<speed>.+)"),
    re.compile(r"Loopback:\s*(?P<loopback>.+)"),
    re.compile(r"Duplex:\s*(?P<duplex>.+)"),
    re.compile(r"Negotiation:\s*(?P<negotiation>.+)"),
    re.compile(r"Mdi\s*:\s*(?P<mdi>.+)"),
    re.compile(r"Clock\s*:\s*(?P<clock>.+)"),
    re.compile(r"Flow-control:\s*(?P<flow_control>.+)"),
    re.compile(r"Hash arithmetic\s*:\s*(?P<hash_arithmetic>.+)"),
    re.compile(r"Maximal BW:\s*(?P<maximal_bw>.+)"),
    re.compile(r"Current BW:\s*(?P<current_bw>.+)"),
)
_NUMBERS = {
    "pvid",
    "mtu",
    "hold_timer_seconds",
    "maximum_frame_length",
    "current_rssi_dbm",
    "current_sinr_db",
    "number_of_ports",
    "number_of_up_ports",
    "fcs_error_packets",
    "address_error_packets",
    "control_field_control_error_packets",
}


def _details(entry: Interface, match: re.Match[str]) -> None:
    for key, value in match.groupdict().items():
        if not populated(value):
            continue
        if key in _NUMBERS or (key == "speed" and value.isdecimal()):
            value = _number(value, match[0])
        elif key in ("bound_to", "tunnel_source_interface"):
            value = interface(value)
        insert(cast(dict, entry), key, value, match[0])


def _setting(entry: Interface, line: str) -> bool:
    for pattern in _DETAILS:
        if match := pattern.fullmatch(line):
            _details(entry, match)
            return True
    if re.match(r"\w+CP\s+", line):
        for part in line.split(","):
            match = re.fullmatch(r"(\S+)\s+(.+)", part.strip())
            if not match:
                raise ValueError(f"Invalid control protocol: {line}")
            if populated(match[2]):
                insert(
                    entry.setdefault("control_protocols", {}), match[1], match[2], line
                )
        return True
    for part in line.removesuffix(",").split(","):
        for pattern in _PORT:
            if match := pattern.fullmatch(part.strip()):
                _details(entry, match)
                break
        else:
            return False
    return True


def _read_interface(state: str, rows: list[str]) -> Interface:
    entry = Interface()
    if populated(state):
        entry["current_state"] = state
    traffic = None
    columns = None
    for line in rows:
        heading = " ".join(line.split())
        if heading == "PortName Status Weight":
            columns = line
        elif columns and not line.startswith("The Number of "):
            add_port(entry.setdefault("ports", {}), columns, line)
        elif line == "Packets statistics:" or _measurement(entry, line):
            continue
        elif (totals := _totals(entry, line)) is not None:
            traffic = totals
        elif not _setting(entry, line):
            if traffic is None or columns:
                raise ValueError(f"Unexpected interface row: {line}")
            _counters(traffic, line)
    return entry


@register(
    OS.HUAWEI_VRP,
    rf"display interface (?P<interface>(?:\d+)?{INTERFACE_ARGUMENT})",
    doc_template="display interface <interface>",
)
@register(OS.HUAWEI_VRP, "display interface gigabitethernet")
@register(OS.HUAWEI_VRP, "display interface")
class DisplayInterfaceParser(
    BaseParser[DisplayInterfaceResult, "DisplayInterfaceResultWithNulls"]
):
    """Parse 'display interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayInterfaceResult:
        """Read the reported interface data."""
        interfaces: dict[str, Interface] = {}
        for header, rows in blocks(lines(output, wrap_ports=True), _HEADER):
            name = port_name(header[1], header[0])
            insert(interfaces, name, _read_interface(header[2], rows), header[0])
        return {"interfaces": interfaces}
