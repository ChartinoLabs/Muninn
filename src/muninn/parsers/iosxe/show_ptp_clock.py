"""Parse IOS-XE show ptp clock output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ptp_clock import ShowPtpClockResultWithNulls


class ShowPtpClockResult(TypedDict):
    """PTP clock properties and timing measurements."""

    device_type: NotRequired[str]
    device_profile: NotRequired[str]
    clock_identity: NotRequired[str]
    clock_domain: NotRequired[int]
    network_transport_protocol: NotRequired[str]
    ptp_ports: NotRequired[int]
    general_ip_dscp: NotRequired[int]
    event_ip_dscp: NotRequired[int]
    priority1: NotRequired[int]
    priority2: NotRequired[int]
    clock_class: NotRequired[int]
    accuracy: NotRequired[str]
    offset_log_variance: NotRequired[int]
    offset_from_master_ns: NotRequired[int]
    mean_path_delay_ns: NotRequired[int]
    steps_removed: NotRequired[int]


_LABELS = {
    "PTP Device Type": "device_type",
    "PTP Device Profile": "device_profile",
    "Clock Identity": "clock_identity",
    "Clock Domain": "clock_domain",
    "Network Transport Protocol": "network_transport_protocol",
    "Number of PTP ports": "ptp_ports",
    "Message general ip dscp": "general_ip_dscp",
    "Message event ip dscp": "event_ip_dscp",
    "Priority1": "priority1",
    "Priority2": "priority2",
    "Class": "clock_class",
    "Accuracy": "accuracy",
    "Offset (log variance)": "offset_log_variance",
    "Offset From Master(ns)": "offset_from_master_ns",
    "Mean Path Delay(ns)": "mean_path_delay_ns",
    "Steps Removed": "steps_removed",
}
_TEXT = {
    "device_type",
    "device_profile",
    "clock_identity",
    "network_transport_protocol",
    "accuracy",
}


@register(OS.CISCO_IOSXE, r"show ptp clock")
class ShowPtpClockParser(BaseParser[ShowPtpClockResult, "ShowPtpClockResultWithNulls"]):
    """Parse ptp clock data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPtpClockResult:
        """Extract the reported values."""
        fields = read_fields(
            output.splitlines(), _LABELS, set(_LABELS.values()) - _TEXT
        )
        if not fields:
            raise ValueError("Incomplete PTP clock")
        return cast(ShowPtpClockResult, fields)
