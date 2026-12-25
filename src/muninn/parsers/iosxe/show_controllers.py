"""Parse IOS-XE show controllers output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers import ShowControllersResultWithNulls

RegisterGroup = Annotated[
    str, SchemaDoc("Register bank name, including the controller or PHY type.")
]
Register = Annotated[str, SchemaDoc("Register name or address as printed.")]


class DriverConfiguration(TypedDict, total=False):
    """Driver configuration block."""

    admin_state: str
    mtu: int
    speed_mbps: int
    speed: str
    duplex: str
    autoneg: str
    stats_interval: int


class Driver(TypedDict):
    """Driver, firmware, and bus identifiers."""

    name: str
    version: str
    firmware: str
    bus: str


class Statistics(TypedDict, total=False):
    """Cumulative packet, byte, and error counters."""

    input_packet_count: int
    input_bytes_count: int
    input_mcast_packets: int
    input_bcast_packets: int
    input_crc_errors: int
    input_overruns: int
    runt_packets: int
    giant_packets: int
    input_pause_frames: int
    output_packet_count: int
    output_bytes_count: int
    output_mcast_packets: int
    output_bcast_packets: int
    output_underruns: int
    output_pause_frames: int


class RegisterBank(TypedDict):
    """Hexadecimal values for one bank and its optional lane number."""

    lane: NotRequired[str]
    registers: dict[Register, str]


class Controller(TypedDict):
    """Configuration and diagnostics for a controller."""

    configuration: NotRequired[DriverConfiguration]
    cumulative_statistics: Statistics
    driver: NotRequired[Driver]
    register_banks: NotRequired[dict[RegisterGroup, RegisterBank]]


class ShowControllersResult(TypedDict):
    """Controller diagnostics by interface."""

    interfaces: dict[InterfaceName, Controller]


def _configuration(lines: Lines) -> DriverConfiguration:
    row = lines.expect(
        rf"Admin State (.+?) MTU {NUMBER} Speed (.+?) Duplex (.+?) "
        rf"Autoneg (.+?) Stats Interval {NUMBER}"
    )
    config = DriverConfiguration()
    if reported(row[1]):
        config["admin_state"] = row[1]
    if row[2]:
        config["mtu"] = int(row[2])
    if speed := re.fullmatch(r"(\d+)mbps", row[3]):
        config["speed_mbps"] = int(speed[1])
    elif reported(row[3].removesuffix("mbps")):
        if not row[3][0].isalpha():
            raise ValueError(f"Invalid controller speed: {row[0]}")
        config["speed"] = row[3]
    if reported(row[4]):
        config["duplex"] = row[4]
    if reported(row[5]):
        config["autoneg"] = row[5]
    if row[6]:
        config["stats_interval"] = int(row[6])
    return config


def _statistics(lines: Lines) -> Statistics:
    counters: dict[str, int] = {}
    seen: set[str] = set()
    while lines.rows:
        label, *values = re.split(r"\s{2,}", lines.next_line, maxsplit=1)
        key = label.lower().replace(" ", "_")
        if key not in Statistics.__annotations__:
            break
        line = lines.rows.popleft()
        if key in seen:
            raise ValueError(f"Duplicate counter: {line}")
        seen.add(key)
        if values and reported(values[0]):
            if not values[0].isdecimal():
                raise ValueError(f"Invalid controller counter: {line}")
            counters[key] = int(values[0])
    return cast(Statistics, counters)


def _registers(lines: Lines) -> dict[str, RegisterBank]:
    banks: dict[str, RegisterBank] = {}
    while header := lines.take(r"(.+?) Register(?:\.|s, Lane (\d+))"):
        bank = RegisterBank(registers={})
        if header[2]:
            bank["lane"] = header[2]
        add(banks, header[1], bank, header[0])
        while row := lines.take(r"\w+:.*"):
            for item in row[0].split():
                pair = re.fullmatch(r"(\w+):([\dA-Fa-f]+)", item)
                if not pair:
                    raise ValueError(f"Invalid register: {row[0]}")
                add(bank["registers"], pair[1], pair[2], row[0])
        if not bank["registers"]:
            raise ValueError(f"No values for {header[0]} at {lines.next_line}")
    return banks


@register(OS.CISCO_IOSXE, "show controllers")
class ShowControllersParser(
    BaseParser[ShowControllersResult, "ShowControllersResultWithNulls"]
):
    """Parse show controllers on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowControllersResult:
        """Attach each configuration to the interface named in the following heading."""
        lines = Lines("\n".join(cli_lines(output)))
        interfaces: dict[str, Controller] = {}
        while lines.rows:
            config = (
                _configuration(lines)
                if lines.take("Driver Configuration Block:")
                else None
            )
            header = lines.expect(rf"({INTERFACE_ARGUMENT}) Cumulative Statistics:")
            name = canonical_interface_name(
                header[1].replace(" ", ""), os=OS.CISCO_IOSXE
            )
            entry = Controller(cumulative_statistics=_statistics(lines))
            if config is not None:
                entry["configuration"] = config
            if driver := lines.take(r"Driver (\S+) ; Ver (.+?) ; FW (.+?) ; bus (\S+)"):
                entry["driver"] = Driver(
                    name=driver[1], version=driver[2], firmware=driver[3], bus=driver[4]
                )
            if banks := _registers(lines):
                entry["register_banks"] = banks
            add(interfaces, name, entry, header[0])
        if not interfaces:
            raise ValueError("No controllers found")
        return {"interfaces": interfaces}
