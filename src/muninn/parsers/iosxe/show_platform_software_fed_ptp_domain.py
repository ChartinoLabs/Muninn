"""Parse IOS-XE FED PTP domain data."""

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
from ._timing import Fields, quantity

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ptp_domain import (
        ShowPlatformSoftwareFedPtpDomainResultWithNulls,
    )

DomainId = Annotated[str, SchemaDoc("PTP domain number.")]


class Domain(TypedDict, total=False):
    """PTP domain settings and status."""

    profile_type: str
    profile_state: str
    clock_mode: str
    delay_mechanism: str
    ptp_clock: str
    mean_path_delay_ns: int
    transport_method: str
    message_general_ip_dscp: int
    message_event_ip_dscp: int
    ttl_value: int
    clocksource: int
    grandmaster: bool | str
    gm_capable: bool | str
    gm_present: bool | str
    neighbor_propagation_delay_threshold_ns: int


class ShowPlatformSoftwareFedPtpDomainResult(TypedDict):
    """PTP data by PTP domain number."""

    domains: dict[DomainId, Domain]


_FIELDS: Fields = {
    "Profile Type": ("profile_type", str),
    "Profile State": ("profile_state", str),
    "Clock Mode": ("clock_mode", str),
    "Delay Mechanism": ("delay_mechanism", str),
    "PTP clock": ("ptp_clock", str),
    "mean_path_delay": ("mean_path_delay_ns", quantity("nanoseconds")),
    "Transport Method": ("transport_method", str),
    "Message general ip dscp": ("message_general_ip_dscp", int),
    "Message event ip dscp": ("message_event_ip_dscp", int),
    "TTL Value": ("ttl_value", int),
    "clocksource": ("clocksource", int),
    "Grandmaster": ("grandmaster", flag),
    "gm_capable": ("gm_capable", flag),
    "gm_present": ("gm_present", flag),
    "neighbor propagation delay threshold": (
        "neighbor_propagation_delay_threshold_ns",
        quantity("ns"),
    ),
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ptp domain",
    doc_template="show platform software fed switch <switch> ptp domain",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ptp domain",
    doc_template="show platform software fed <mode> ptp domain",
)
class ShowPlatformSoftwareFedPtpDomainParser(
    BaseParser[
        ShowPlatformSoftwareFedPtpDomainResult,
        "ShowPlatformSoftwareFedPtpDomainResultWithNulls",
    ]
):
    """Parse FED PTP domain data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPtpDomainResult:
        """Read FED PTP domain data."""
        entries = named_blocks(
            report(output).rows, re.compile(r"Displaying data for domain number (\d+)")
        )
        return {
            "domains": {
                name: cast(Domain, ptp_fields(body, _FIELDS))
                for name, body in entries.items()
            }
        }
