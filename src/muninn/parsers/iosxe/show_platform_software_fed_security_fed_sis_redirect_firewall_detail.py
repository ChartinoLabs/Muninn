"""Parse IOS-XE FED SIS redirect firewall details."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import VrfId, fed_lines
from muninn.parsers.iosxe._fields import add, blocks, labeled_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_sis_redirect_firewall_detail import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailResultWithNulls,
    )


ServiceId = Annotated[str, SchemaDoc("Firewall service ID.")]


class Service(TypedDict, total=False):
    """Firewall prefix, handles and adjacency information."""

    ip: str
    redirect_hdl: str
    htm_hdl: str
    route_prefix: str
    next_hop: str
    adj_last_modified: str
    adj_oce_type: str
    adj_oce_sub_type: str


class ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailResult(TypedDict):
    """Firewall details by VRF and service ID."""

    vrfs: dict[VrfId, dict[ServiceId, Service]]


_LABELS = {
    "IP": "ip",
    "Redirect Hdl": "redirect_hdl",
    "HTM Hdl": "htm_hdl",
    "Route Prefix": "route_prefix",
    "Next Hop": "next_hop",
    "Adj Last Modified": "adj_last_modified",
    "Adj OCE Type": "adj_oce_type",
    "Adj OCE Sub-Type": "adj_oce_sub_type",
}


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed sis-redirect firewall service-id (?P<service_id>[^\s|]+) detail"
    ),
    doc_template=(
        "show platform software fed <mode> "
        "security-fed sis-redirect firewall service-id <service-id> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed sis-redirect firewall service-id (?P<service_id>[^\s|]+) detail"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed sis-redirect firewall service-id <service-id> detail"
    ),
)
class ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailResult,
        "ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailResultWithNulls",
    ]
):
    """Parse FED SIS redirect firewall details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailResult:
        """Read SIS redirect firewall details."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallDetailResult(
            vrfs={}
        )
        for service, rows in blocks(list(lines.rows), r"Service ID\s*:\s*(\d+)"):
            section = Lines.from_rows(rows)
            vrf = section.expect(r"VRF ID\s*:\s*(\d+)")[1]
            fields = labeled_fields(list(section.rows), _LABELS)
            if not fields:
                raise ValueError(f"Missing firewall details for {service[0]}")
            add(
                result["vrfs"].setdefault(vrf, {}),
                service[1],
                cast(Service, fields),
                service[0],
            )
        return result
