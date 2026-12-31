"""Parse HP ProCurve 'show system' output."""

import re
from typing import (
    TYPE_CHECKING,
    ClassVar,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.hp_procurve._procurve_fields import (
    blocks,
    fields,
    insert,
    lines,
    split_at,
)
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_system import ShowSystemResultWithNulls


class Member(TypedDict, total=False):
    """System information for one VSF member."""

    rom_version: str
    uptime: str
    cpu_utilization_percent: int
    mac_address: str
    serial_number: str
    memory_total: int
    memory_free: int


class ShowSystemResult(TypedDict, total=False):
    """General system information and standalone or per-member resources."""

    system_name: str
    system_contact: str
    system_location: str
    mac_age_time_seconds: int
    time_zone: int
    daylight_time_rule: str
    software_revision: str
    base_mac_address: str
    allow_v1_modules: bool
    allow_v2_modules: bool
    rom_version: str
    serial_number: str
    uptime: str
    cpu_utilization_percent: int
    memory_total: int
    memory_free: int
    ip_mgmt_packets_rx: int
    ip_mgmt_packets_tx: int
    packet_buffers_total: int
    packet_buffers_free: int
    packet_buffers_lowest: int
    packet_buffers_missed: int
    members: dict[SwitchNumber, Member]


_RESOURCES = {
    "ROM Version": "rom_version",
    "Serial Number": "serial_number",
    "Up Time": "uptime",
    "CPU Util (%)": "cpu_utilization_percent",
    "Memory - Total": "memory_total",
    "Free": "memory_free",
}
_SYSTEM = {
    **_RESOURCES,
    "System Name": "system_name",
    "System Contact": "system_contact",
    "System Location": "system_location",
    "MAC Age Time (sec)": "mac_age_time_seconds",
    "Time Zone": "time_zone",
    "Daylight Time Rule": "daylight_time_rule",
    "Software revision": "software_revision",
    "Base MAC Addr": "base_mac_address",
    "Allow V1 Modules": "allow_v1_modules",
    "Allow V2 Modules": "allow_v2_modules",
    "IP Mgmt - Pkts Rx": "ip_mgmt_packets_rx",
    "Pkts Tx": "ip_mgmt_packets_tx",
    "Packet - Total": "packet_buffers_total",
    "Buffers Free": "packet_buffers_free",
    "Lowest": "packet_buffers_lowest",
    "Missed": "packet_buffers_missed",
}
_NUMBERS = (
    "mac_age_time_seconds",
    "time_zone",
    "cpu_utilization_percent",
    "memory_total",
    "memory_free",
    "ip_mgmt_packets_rx",
    "ip_mgmt_packets_tx",
    "packet_buffers_total",
    "packet_buffers_free",
    "packet_buffers_lowest",
    "packet_buffers_missed",
)
_MEMBER = r"VSF-Member\s*:\s*(\d+)"
_SECOND = re.compile(
    r"\s+(?=(?:Base MAC Addr|Serial Number|Memory\s+- Total|Free|"
    r"Packet\s+- Total|Buffers\s+Free)\s*:)"
)
_TEXT = ("System Name", "System Contact", "System Location")


def _unfold(output: str) -> str:
    # Join full-width text before cli_lines strips a space at the wrap.
    result: list[str] = []
    wrapped = False
    for row in output.splitlines():
        if wrapped and row.startswith(" " * 23):
            result[-1] += row[23:]
        else:
            result.append(row)
        wrapped = len(row) == 78 and result[-1].lstrip().startswith(_TEXT)
    return "\n".join(result)


def _labels(rows: list[str]) -> list[str]:
    labels = []
    for row in rows:
        if row.count(":") < 2 or row.lstrip().startswith(_TEXT):
            labels.append(row)
        else:
            labels.extend(_SECOND.split(row.strip(), maxsplit=1))
    return labels


@register(OS.HP_PROCURVE, "show system")
class ShowSystemParser(BaseParser[ShowSystemResult, "ShowSystemResultWithNulls"]):
    """Parse 'show system'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemResult:
        """Read the output of 'show system'."""
        rows = lines(
            _unfold(output),
            cls.command,
            "Status and Counters - General System Information",
        )
        system, members = split_at(rows, _MEMBER)
        data = fields(
            _labels(system),
            _SYSTEM,
            numbers=_NUMBERS,
            flags=("allow_v1_modules", "allow_v2_modules"),
        )
        if not data:
            raise ValueError("Missing system information")
        result = cast(ShowSystemResult, data)
        for key, body in blocks(members, _MEMBER):
            values = fields(
                body, {**_RESOURCES, "MAC Addr": "mac_address"}, numbers=_NUMBERS
            )
            if not values:
                raise ValueError(f"Missing system information for VSF member {key}")
            insert(result.setdefault("members", {}), key, cast(Member, values), body[0])
        return result
