"""Parse 'show sysinfo' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import Field, lines, quantity, settings
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_sysinfo import ShowSysinfoResultWithNulls


class ShowSysinfoResult(TypedDict, total=False):
    """Controller system information."""

    manufacturer_name: str
    product_name: str
    product_version: str
    bootloader_version: str
    field_recovery_image_version: str
    firmware_version: str
    build_type: str
    system_name: str
    system_location: str
    system_contact: str
    system_object_id: str
    ip_address: str
    last_reset: str
    system_up_time: str
    system_timezone_location: str
    system_stats_realtime_interval: int
    system_stats_normal_interval: int
    configured_country: str
    operating_environment: str
    internal_temp_alarm_limits_c: str
    internal_temperature_c: int
    external_temperature_c: int
    fan_status_rpm: int
    state_of_802_11b_network: str
    state_of_802_11a_network: str
    number_of_wlans: int
    number_of_active_clients: int
    memory_current_usage: str
    memory_average_usage: str
    cpu_current_usage: str
    cpu_average_usage: str
    burned_in_mac_address: str
    maximum_number_of_aps_supported: int


_LABELS: dict[str, Field] = {
    "Manufacturer's Name": "manufacturer_name",
    "Product Name": "product_name",
    "Product Version": "product_version",
    "Bootloader Version": "bootloader_version",
    "Field Recovery Image Version": "field_recovery_image_version",
    "Firmware Version": "firmware_version",
    "Build Type": "build_type",
    "System Name": "system_name",
    "System Location": "system_location",
    "System Contact": "system_contact",
    "System ObjectID": "system_object_id",
    "IP Address": "ip_address",
    "Last Reset": "last_reset",
    "System Up Time": "system_up_time",
    "System Timezone Location": "system_timezone_location",
    "System Stats Realtime Interval": ("system_stats_realtime_interval", int),
    "System Stats Normal Interval": ("system_stats_normal_interval", int),
    "Configured Country": "configured_country",
    "Operating Environment": "operating_environment",
    "Internal Temp Alarm Limits": "internal_temp_alarm_limits_c",
    "Internal Temperature": ("internal_temperature_c", quantity("C")),
    "External Temperature": ("external_temperature_c", quantity("C")),
    "Fan Status": ("fan_status_rpm", quantity("rpm")),
    "State of 802.11b Network": "state_of_802_11b_network",
    "State of 802.11a Network": "state_of_802_11a_network",
    "Number of WLANs": ("number_of_wlans", int),
    "Number of Active Clients": ("number_of_active_clients", int),
    "Memory Current Usage": "memory_current_usage",
    "Memory Average Usage": "memory_average_usage",
    "CPU Current Usage": "cpu_current_usage",
    "CPU Average Usage": "cpu_average_usage",
    "Burned-in MAC Address": "burned_in_mac_address",
    "Maximum number of APs supported": ("maximum_number_of_aps_supported", int),
}


@register(OS.CISCO_AIREOS, "show sysinfo")
class ShowSysinfoParser(BaseParser[ShowSysinfoResult, "ShowSysinfoResultWithNulls"]):
    """Parse 'show sysinfo'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSysinfoResult:
        """Read the reported controller system information."""
        result = settings(lines(output), _LABELS)
        if not result:
            raise ValueError("No controller system information")
        return cast(ShowSysinfoResult, result)
