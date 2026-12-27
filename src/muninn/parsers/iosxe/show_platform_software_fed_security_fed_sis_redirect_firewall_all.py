"""Parse IOS-XE FED SIS redirect firewall services."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_access import (
    HEX,
    VrfId,
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import add
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_sis_redirect_firewall_all import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllResultWithNulls,
    )


ServiceId = Annotated[str, SchemaDoc("Firewall service ID.")]


class Service(TypedDict, total=False):
    """Service address and forwarding handles."""

    ip: str
    aal_hdl: str
    redirect_hdl: str
    htm_hdl: str


class ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllResult(TypedDict):
    """Firewall services by VRF ID and service ID."""

    vrfs: dict[VrfId, dict[ServiceId, Service]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed sis-redirect firewall all"
    ),
    doc_template=(
        "show platform software fed <mode> security-fed sis-redirect firewall all"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed sis-redirect firewall all"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed sis-redirect firewall all"
    ),
)
class ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllResult,
        "ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllResultWithNulls",
    ]
):
    """Parse FED SIS redirect firewall services."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllResult:
        """Read SIS redirect firewall services."""
        lines = fed_lines(output)
        lines.expect("Printing firewall information")
        lines.expect(r"-+")
        starts = heading(
            lines, "| Service ID | VRF ID | IP | AAL Hdl | Redirect Hdl | HTM Hdl |"
        )
        result = ShowPlatformSoftwareFedSecurityFedSisRedirectFirewallAllResult(vrfs={})
        pattern = (
            rf"(\d+)\s+(\d+)\s+(?P<ip>{IPV4_ADDRESS}|{PLACEHOLDER})"
            rf"\s+(?P<aal_hdl>{HEX}|{PLACEHOLDER})\s+(?P<redirect_hdl>{HEX}|{PLACEHOLDER})"
            rf"\s+(?P<htm_hdl>{HEX}|{PLACEHOLDER})"
        )
        for row in column_rows(lines, pattern, starts):
            services = result["vrfs"].setdefault(row[2], {})
            add(services, row[1], cast(Service, values(row)), row[0])
        lines.expect(r"-+")
        lines.finish()
        return result
