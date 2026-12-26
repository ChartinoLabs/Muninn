"""Parse IOS-XE show mdns-sd summary vlan output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import cli_lines, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_summary_vlan import (
        ShowMdnsSdSummaryVlanResultWithNulls,
    )


class ShowMdnsSdSummaryVlanResult(TypedDict, total=False):
    """mDNS settings for the reported VLAN or VLAN interface."""

    vlan: int
    interface: str
    mdns_gateway: str
    mdns_service_policy: str
    active_query: str
    status: str
    periodicity_seconds: int
    periodicity_minutes: int
    transport_type: str
    service_instance_suffix: str
    mdns_query_type: str
    sdg_agent_ip: str
    source_interface: str


_LABELS = {
    "VLAN": "vlan",
    "Interface": "interface",
    "mDNS Gateway": "mdns_gateway",
    "mDNS Service Policy": "mdns_service_policy",
    "Active Query": "active_query",
    "Status": "status",
    "Periodicity Seconds": "periodicity_seconds",
    "Periodicity Minutes": "periodicity_minutes",
    "Transport Type": "transport_type",
    "Service Instance Suffix": "service_instance_suffix",
    "mDNS Query Type": "mdns_query_type",
    "SDG Agent IP": "sdg_agent_ip",
    "Source Interface": "source_interface",
}


@register(
    OS.CISCO_IOSXE,
    r"show mdns-sd summary interface vlan (?P<vlan>\d+)",
    doc_template="show mdns-sd summary interface vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    r"show mdns-sd summary vlan (?P<vlan>\d+)",
    doc_template="show mdns-sd summary vlan <vlan>",
)
class ShowMdnsSdSummaryVlanParser(
    BaseParser[ShowMdnsSdSummaryVlanResult, "ShowMdnsSdSummaryVlanResultWithNulls"]
):
    """Parse show mdns-sd summary vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdSummaryVlanResult:
        """Read the CLI output."""
        lines = []
        for line in cli_lines(output):
            if match := re.fullmatch(r":\s*Periodicity\s+(.+)\s+minutes", line):
                line = f"Periodicity Minutes: {match[1]}"
            lines.append(line)
        fields = read_fields(
            lines,
            _LABELS,
            {"vlan", "periodicity_seconds", "periodicity_minutes"},
            strict=True,
        )
        if len(fields.keys() & {"interface", "vlan"}) != 1 or len(fields) < 2:
            raise ValueError("Expected mDNS settings for one VLAN or interface")
        for key in ("interface", "source_interface"):
            if key in fields:
                fields[key] = canonical_interface_name(
                    str(fields[key]), os=OS.CISCO_IOSXE
                )
        for key in ("mdns_service_policy", "service_instance_suffix"):
            if fields.get(key) == "Not-Configured":
                del fields[key]
        return cast(ShowMdnsSdSummaryVlanResult, fields)
