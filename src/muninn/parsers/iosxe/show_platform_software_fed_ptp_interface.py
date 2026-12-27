"""Parse IOS-XE FED PTP port data."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import ptp_fields, report
from ._fields import named_blocks
from ._qfp_fields import flag
from ._timing import Fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ptp_interface import (
        ShowPlatformSoftwareFedPtpInterfaceResultWithNulls,
    )

InterfaceId = Annotated[str, SchemaDoc("Hexadecimal interface ID.")]


class Port(TypedDict, total=False):
    """PTP port settings and status."""

    port_mac_address: str
    port_clock_identity: str
    port_number: int
    ptp_version: int
    domain_value: int
    profile_type: str
    clock_mode: str
    delay_mechanism: str
    port_enabled: bool | str
    ptt_port_enabled: bool | str
    state: str
    sync_seq_num: int
    delay_req_seq_num: int
    sync_interval_log_mean: int
    delay_interval_log_mean: int
    ptp_vlan_is_valid: bool | str
    ptp_vlan_id: int
    port_mode: str
    tag_native_vlan: bool | str
    num_sync_messages_transmitted: int
    num_followup_messages_transmitted: int
    num_sync_messages_received: int
    num_followup_messages_received: int
    num_delay_requests_transmitted: int
    num_delay_responses_received: int
    num_delay_requests_received: int
    num_delay_responses_transmitted: int


class ShowPlatformSoftwareFedPtpInterfaceResult(TypedDict):
    """PTP data by Hexadecimal interface ID."""

    interfaces: dict[InterfaceId, Port]


_FIELDS: Fields = {
    "Port Mac Address": ("port_mac_address", str),
    "Port Clock Identity": ("port_clock_identity", str),
    "Port number": ("port_number", int),
    "PTP Version": ("ptp_version", int),
    "domain_value": ("domain_value", int),
    "Profile Type": ("profile_type", str),
    "Clock Mode": ("clock_mode", str),
    "Delay mechanism": ("delay_mechanism", str),
    "port_enabled": ("port_enabled", flag),
    "ptt_port_enabled": ("ptt_port_enabled", flag),
    "Port state": ("state", str),
    "sync_seq_num": ("sync_seq_num", int),
    "delay_req_seq_num": ("delay_req_seq_num", int),
    "log mean sync interval": ("sync_interval_log_mean", int),
    "log mean delay interval": ("delay_interval_log_mean", int),
    "ptp vlan is valid": ("ptp_vlan_is_valid", flag),
    "ptp vlan id": ("ptp_vlan_id", int),
    "port mode": ("port_mode", str),
    "tag native vlan": ("tag_native_vlan", flag),
    "num sync messages transmitted": ("num_sync_messages_transmitted", int),
    "num followup messages transmitted": ("num_followup_messages_transmitted", int),
    "num sync messages received": ("num_sync_messages_received", int),
    "num followup messages received": ("num_followup_messages_received", int),
    "num delay requests transmitted": ("num_delay_requests_transmitted", int),
    "num delay responses received": ("num_delay_responses_received", int),
    "num delay requests received": ("num_delay_requests_received", int),
    "num delay responses transmitted": ("num_delay_responses_transmitted", int),
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ptp "
    r"interface (?P<interface>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> ptp interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ptp "
    r"interface (?P<interface>[^\s|]+)",
    doc_template="show platform software fed <mode> ptp interface <interface>",
)
class ShowPlatformSoftwareFedPtpInterfaceParser(
    BaseParser[
        ShowPlatformSoftwareFedPtpInterfaceResult,
        "ShowPlatformSoftwareFedPtpInterfaceResultWithNulls",
    ]
):
    """Parse FED PTP port data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPtpInterfaceResult:
        """Read FED PTP port data."""
        entries = named_blocks(
            report(output).rows,
            re.compile(r"Displaying port data for if_id ([\da-fA-F]+)"),
        )
        return {
            "interfaces": {
                name: cast(Port, ptp_fields(body, _FIELDS))
                for name, body in entries.items()
            }
        }
