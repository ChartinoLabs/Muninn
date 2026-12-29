"""Parse Aruba AOS-CX 'show system' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.aruba_aoscx._aoscx_fields import field_rows, lines, number
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_system import ShowSystemResultWithNulls


class ShowSystemResult(TypedDict, total=False):
    """System identification, software, uptime, and resource utilization."""

    hostname: str
    system_description: str
    system_contact: str
    system_location: str
    vendor: str
    product_name: str
    chassis_serial_number: str
    base_mac_address: str
    aos_cx_version: str
    time_zone: str
    uptime: str
    cpu_utilization_percent: int
    cpu_utilization_avg_1_min_percent: int
    cpu_utilization_avg_5_min_percent: int
    memory_usage_percent: int


_LABELS = {
    "Hostname": "hostname",
    "System Description": "system_description",
    "System Contact": "system_contact",
    "System Location": "system_location",
    "Vendor": "vendor",
    "Product Name": "product_name",
    "Chassis Serial Nbr": "chassis_serial_number",
    "Base MAC Address": "base_mac_address",
    "ArubaOS-CX Version": "aos_cx_version",
    "AOS-CX Version": "aos_cx_version",
    "Time Zone": "time_zone",
    "Up Time": "uptime",
    "CPU Util (%)": "cpu_utilization_percent",
    "CPU Util (% avg 1 min)": "cpu_utilization_avg_1_min_percent",
    "CPU Util (% avg 5 min)": "cpu_utilization_avg_5_min_percent",
    "Memory Usage (%)": "memory_usage_percent",
}


@register(OS.ARUBA_AOSCX, "show system")
class ShowSystemParser(BaseParser[ShowSystemResult, "ShowSystemResultWithNulls"]):
    """Parse 'show system'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemResult:
        """Read system identity, uptime, and utilization."""
        data = {
            key: number(value, row) if key.endswith("_percent") else value
            for key, value, row in field_rows(lines(output, cls.command), _LABELS)
        }
        if not data:
            raise ValueError("Missing system data")
        return cast(ShowSystemResult, data)
