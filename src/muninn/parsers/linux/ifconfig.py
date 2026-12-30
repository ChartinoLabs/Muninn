"""Parser for 'ifconfig' command on Linux."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.linux._shell_output import command_lines
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.linux.ifconfig import IfconfigResultWithNulls


IPv4Address = Annotated[str, SchemaDoc("IPv4 address assigned to the interface.")]
IPv6Address = Annotated[str, SchemaDoc("IPv6 address assigned to the interface.")]


class IPv4Entry(TypedDict):
    """Schema for an IPv4 address entry."""

    address: str
    netmask: str
    broadcast: NotRequired[str]


class IPv6Entry(TypedDict):
    """Schema for an IPv6 address entry."""

    address: str
    prefix_length: int
    scope_id: str


class Counters(TypedDict):
    """Schema for interface RX/TX counters."""

    rx_packets: NotRequired[int]
    rx_bytes: NotRequired[int]
    rx_bytes_display: NotRequired[str]
    rx_errors: NotRequired[int]
    rx_dropped: NotRequired[int]
    rx_overruns: NotRequired[int]
    rx_frame: NotRequired[int]
    tx_packets: NotRequired[int]
    tx_bytes: NotRequired[int]
    tx_bytes_display: NotRequired[str]
    tx_errors: NotRequired[int]
    tx_dropped: NotRequired[int]
    tx_overruns: NotRequired[int]
    tx_carrier: NotRequired[int]
    tx_collisions: NotRequired[int]


class InterfaceEntry(TypedDict):
    """Schema for a single interface from ifconfig output."""

    flags: str
    mtu: int
    metric: NotRequired[int]
    mac_address: NotRequired[str]
    link_encap: NotRequired[str]
    tx_queue_length: NotRequired[int]
    ipv4: NotRequired[dict[IPv4Address, IPv4Entry]]
    ipv6: NotRequired[dict[IPv6Address, IPv6Entry]]
    counters: NotRequired[Counters]
    device_interrupt: NotRequired[int]
    device_memory: NotRequired[str]


IfconfigResult = dict[InterfaceName, InterfaceEntry]

# Modern ifconfig format (iproute2-style):
# eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
_IFACE_HEADER_RE = re.compile(
    r"^(?P<name>\S+?):\s+flags=\d+<(?P<flags>[^>]*)>\s+mtu\s+(?P<mtu>\d+)"
)

# inet 192.168.1.1  netmask 255.255.255.0  broadcast 192.168.1.255
_INET_RE = re.compile(
    r"^\s+inet\s+(?P<addr>\S+)"
    r"\s+netmask\s+(?P<netmask>\S+)"
    r"(?:\s+broadcast\s+(?P<broadcast>\S+))?"
)

# inet6 fe80::1  prefixlen 64  scopeid 0x20<link>
_INET6_RE = re.compile(
    r"^\s+inet6\s+(?P<addr>\S+)"
    r"\s+prefixlen\s+(?P<prefixlen>\d+)"
    r"\s+scopeid\s+(?P<scopeid>\S+)"
)

# ether 02:42:04:ff:68:9b  txqueuelen 0  (Ethernet)
# loop  txqueuelen 1000  (Local Loopback)
_LINK_RE = re.compile(
    r"^\s+(?P<type>ether|loop)\s+"
    r"(?:(?P<mac>[0-9a-f:]+)\s+)?"
    r"txqueuelen\s+(?P<txq>\d+)"
    r"\s+\((?P<encap>[^)]+)\)"
)

# RX packets 2567079  bytes 636136982 (606.6 MiB)
_RX_PACKETS_RE = re.compile(
    r"^\s+RX\s+packets\s+(?P<packets>\d+)\s+bytes\s+(?P<bytes>\d+)"
)

# RX errors 0  dropped 0  overruns 0  frame 0
_RX_ERRORS_RE = re.compile(
    r"^\s+RX\s+errors\s+(?P<errors>\d+)"
    r"\s+dropped\s+(?P<dropped>\d+)"
    r"\s+overruns\s+(?P<overruns>\d+)"
    r"\s+frame\s+(?P<frame>\d+)"
)

# TX packets 3057807  bytes 628781252 (599.6 MiB)
_TX_PACKETS_RE = re.compile(
    r"^\s+TX\s+packets\s+(?P<packets>\d+)\s+bytes\s+(?P<bytes>\d+)"
)

# TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0
_TX_ERRORS_RE = re.compile(
    r"^\s+TX\s+errors\s+(?P<errors>\d+)"
    r"\s+dropped\s+(?P<dropped>\d+)"
    r"\s+overruns\s+(?P<overruns>\d+)"
    r"\s+carrier\s+(?P<carrier>\d+)"
    r"\s+collisions\s+(?P<collisions>\d+)"
)

# device interrupt 16  memory 0xe9200000-e9220000
_DEVICE_RE = re.compile(
    r"^\s+device\s+interrupt\s+(?P<irq>\d+)"
    r"(?:\s+memory\s+(?P<memory>\S+))?"
)


_LEGACY_HEADER = re.compile(
    r"(?P<name>\S+)\s+Link encap:(?P<encap>\S+(?: (?!HWaddr\b)\S+)*)"
    rf"(?:\s+HWaddr\s+(?P<mac>{MAC_ADDRESS_COLON}))?"
)
_LEGACY_INET = re.compile(
    rf"inet addr:(?P<addr>{IPV4_ADDRESS})(?:\s+Bcast:(?P<broadcast>{IPV4_ADDRESS}))?"
    rf"\s+Mask:(?P<netmask>{IPV4_ADDRESS})"
)
_LEGACY_INET6 = re.compile(
    r"inet6 addr:\s+(?P<addr>\S+)/(?P<prefixlen>\d+)\s+Scope:(?P<scopeid>\S+)"
)
_LEGACY_FLAGS = re.compile(r"(.+?)\s+MTU:(\d+)\s+Metric:(\d+|--?|N/A)")
_LEGACY_QUEUE = re.compile(r"collisions:(\d+)\s+txqueuelen:(\d+|--?|N/A)")
_LEGACY_COUNTERS = (
    re.compile(
        r"RX packets:(?P<rx_packets>\S+)\s+errors:(?P<rx_errors>\S+)"
        r"\s+dropped:(?P<rx_dropped>\S+)\s+overruns:(?P<rx_overruns>\S+)"
        r"\s+frame:(?P<rx_frame>\S+)"
    ),
    re.compile(
        r"TX packets:(?P<tx_packets>\S+)\s+errors:(?P<tx_errors>\S+)"
        r"\s+dropped:(?P<tx_dropped>\S+)\s+overruns:(?P<tx_overruns>\S+)"
        r"\s+carrier:(?P<tx_carrier>\S+)"
    ),
    re.compile(
        r"RX bytes:(?P<rx_bytes>\S+)\s+\((?P<rx_bytes_display>[^)]+)\)"
        r"\s+TX bytes:(?P<tx_bytes>\S+)\s+\((?P<tx_bytes_display>[^)]+)\)"
    ),
)


def _legacy_counters(line: str, counters: dict[str, int | str]) -> None:
    for pattern in _LEGACY_COUNTERS:
        if match := pattern.fullmatch(line):
            for field, value in match.groupdict().items():
                if field in counters:
                    raise ValueError(f"Repeated counter: {line}")
                if populated(value):
                    if not field.endswith("_display") and not value.isdecimal():
                        raise ValueError(f"Invalid counter: {line}")
                    counters[field] = (
                        value if field.endswith("_display") else int(value)
                    )
            return
    raise ValueError(f"Invalid ifconfig row: {line}")


def _legacy_flags(header: re.Match[str], rows: list[str]) -> InterfaceEntry:
    matches = [m for row in rows if (m := _LEGACY_FLAGS.fullmatch(row))]
    if len(matches) != 1:
        raise ValueError(f"Invalid flags and MTU under {header[0]}: {rows}")
    flags = matches[0]
    rows.remove(flags[0])
    entry = InterfaceEntry(
        link_encap=header["encap"],
        flags=flags[1],
        mtu=int(flags[2]),
    )
    if populated(flags[3]):
        entry["metric"] = int(flags[3])
    if header["mac"]:
        entry["mac_address"] = header["mac"]
    return entry


def _legacy_interface(header: re.Match[str], rows: list[str]) -> InterfaceEntry:
    entry = _legacy_flags(header, rows)
    counters: dict[str, int | str] = {}
    for line in rows:
        if match := _LEGACY_INET.fullmatch(line):
            if match["addr"] in entry.get("ipv4", {}):
                raise ValueError(f"Repeated address: {line}")
            _add_ipv4(match, entry)
        elif match := _LEGACY_INET6.fullmatch(line):
            if match["addr"] in entry.get("ipv6", {}):
                raise ValueError(f"Repeated address: {line}")
            _add_ipv6(match, entry)
        elif match := _LEGACY_QUEUE.fullmatch(line):
            if "tx_collisions" in counters:
                raise ValueError(f"Repeated queue: {line}")
            counters["tx_collisions"] = int(match[1])
            if populated(match[2]):
                entry["tx_queue_length"] = int(match[2])
        else:
            _legacy_counters(line, counters)
    if counters:
        entry["counters"] = cast(Counters, counters)
    return entry


def _parse_legacy(output: str) -> IfconfigResult:
    result: IfconfigResult = {}
    header = None
    name = ""
    rows: list[str] = []
    output = re.sub(
        r"(?m)^(\s*\S+)[ \t]*\r?\n[ \t]+Link encap:", r"\1 Link encap:", output
    )
    for line in command_lines(output, "ifconfig"):
        if match := _LEGACY_HEADER.fullmatch(line):
            if header:
                result[name] = _legacy_interface(header, rows)
            header = match
            name = canonical_interface_name(header["name"], os=OS.LINUX)
            if name in result:
                raise ValueError(f"Repeated interface: {line}")
            rows = []
        elif not header:
            raise ValueError(f"Expected ifconfig header: {line}")
        else:
            rows.append(line)
    if not header:
        raise ValueError("No interfaces found in ifconfig output")
    result[name] = _legacy_interface(header, rows)
    return result


def _parse_interface_block(lines: list[str]) -> tuple[str, InterfaceEntry] | None:
    """Parse a single interface block into a (name, InterfaceEntry) tuple."""
    if not lines:
        return None

    header_match = _IFACE_HEADER_RE.match(lines[0])
    if not header_match:
        return None

    name = header_match.group("name")
    counters: Counters = {}

    entry: InterfaceEntry = {
        "flags": header_match.group("flags"),
        "mtu": int(header_match.group("mtu")),
    }

    for line in lines[1:]:
        _parse_detail_line(line, entry, counters)

    if counters:
        entry["counters"] = counters
    return name, entry


def _parse_inet(line: str, entry: InterfaceEntry) -> bool:
    """Parse an IPv4 address line. Returns True if matched."""
    match = _INET_RE.match(line)
    if not match:
        return False
    _add_ipv4(match, entry)
    return True


def _add_ipv4(match: re.Match[str], entry: InterfaceEntry) -> None:
    addr = match.group("addr")
    ipv4_entry = IPv4Entry(address=addr, netmask=match.group("netmask"))
    if match.group("broadcast"):
        ipv4_entry["broadcast"] = match.group("broadcast")
    entry.setdefault("ipv4", {})[addr] = ipv4_entry


def _parse_inet6(line: str, entry: InterfaceEntry) -> bool:
    """Parse an IPv6 address line. Returns True if matched."""
    match = _INET6_RE.match(line)
    if not match:
        return False
    _add_ipv6(match, entry)
    return True


def _add_ipv6(match: re.Match[str], entry: InterfaceEntry) -> None:
    addr = match.group("addr")
    entry.setdefault("ipv6", {})[addr] = IPv6Entry(
        address=addr,
        prefix_length=int(match.group("prefixlen")),
        scope_id=match.group("scopeid"),
    )


def _parse_link(line: str, entry: InterfaceEntry) -> bool:
    """Parse a link/encap line. Returns True if matched."""
    match = _LINK_RE.match(line)
    if not match:
        return False
    entry["link_encap"] = match.group("encap")
    entry["tx_queue_length"] = int(match.group("txq"))
    if match.group("mac"):
        entry["mac_address"] = match.group("mac")
    return True


def _parse_rx_counters(line: str, counters: Counters) -> bool:
    """Parse RX packets/bytes and RX errors lines. Returns True if matched."""
    match = _RX_PACKETS_RE.match(line)
    if match:
        counters["rx_packets"] = int(match.group("packets"))
        counters["rx_bytes"] = int(match.group("bytes"))
        return True
    match = _RX_ERRORS_RE.match(line)
    if match:
        counters["rx_errors"] = int(match.group("errors"))
        counters["rx_dropped"] = int(match.group("dropped"))
        counters["rx_overruns"] = int(match.group("overruns"))
        counters["rx_frame"] = int(match.group("frame"))
        return True
    return False


def _parse_tx_counters(line: str, counters: Counters) -> bool:
    """Parse TX packets/bytes and TX errors lines. Returns True if matched."""
    match = _TX_PACKETS_RE.match(line)
    if match:
        counters["tx_packets"] = int(match.group("packets"))
        counters["tx_bytes"] = int(match.group("bytes"))
        return True
    match = _TX_ERRORS_RE.match(line)
    if match:
        counters["tx_errors"] = int(match.group("errors"))
        counters["tx_dropped"] = int(match.group("dropped"))
        counters["tx_overruns"] = int(match.group("overruns"))
        counters["tx_carrier"] = int(match.group("carrier"))
        counters["tx_collisions"] = int(match.group("collisions"))
        return True
    return False


def _parse_device_info(line: str, entry: InterfaceEntry) -> bool:
    """Parse device interrupt/memory line. Returns True if matched."""
    match = _DEVICE_RE.match(line)
    if not match:
        return False
    entry["device_interrupt"] = int(match.group("irq"))
    if match.group("memory"):
        entry["device_memory"] = match.group("memory")
    return True


def _parse_detail_line(line: str, entry: InterfaceEntry, counters: Counters) -> None:
    """Dispatch a single detail line to the appropriate sub-parser."""
    if _parse_inet(line, entry):
        return
    if _parse_inet6(line, entry):
        return
    if _parse_link(line, entry):
        return
    if _parse_rx_counters(line, counters):
        return
    if _parse_tx_counters(line, counters):
        return
    _parse_device_info(line, entry)


@register(OS.LINUX, "ifconfig")
class IfconfigParser(BaseParser[IfconfigResult, "IfconfigResultWithNulls"]):
    """Parser for 'ifconfig' command on Linux.

    Parses interface information including flags, MTU, MAC addresses,
    IPv4/IPv6 addresses, and TX/RX counters.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> IfconfigResult:
        """Parse 'ifconfig' output on Linux.

        Args:
            output: Raw CLI output from the ifconfig command.

        Returns:
            Dict of interface entries keyed by interface name.

        Raises:
            ValueError: If no interfaces can be parsed.
        """
        result: IfconfigResult = {}
        current_block: list[str] = []

        for line in output.splitlines():
            # An interface header starts at column 0 (no leading whitespace)
            if line and not line[0].isspace():
                parsed = _parse_interface_block(current_block)
                if parsed:
                    result[parsed[0]] = parsed[1]
                current_block = [line]
            elif line.strip():
                current_block.append(line)

        # Process the last block
        parsed = _parse_interface_block(current_block)
        if parsed:
            result[parsed[0]] = parsed[1]

        if not result and "Link encap:" in output:
            return _parse_legacy(output)
        if not result:
            msg = "No interfaces found in ifconfig output"
            raise ValueError(msg)

        return result
