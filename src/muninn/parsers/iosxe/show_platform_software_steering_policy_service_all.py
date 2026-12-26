"""Parse IOS-XE steering service metadata."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT, PLACEHOLDER
from ._fields import CELL, add, cli_lines
from ._l2vpn import match_columns
from ._sdwan import read_heading
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_steering_policy_service_all import (
        ShowPlatformSoftwareSteeringPolicyServiceAllResultWithNulls,
    )


ServiceId = Annotated[str, SchemaDoc("Redirect service ID.")]
ServiceVrf = Annotated[str, SchemaDoc("Service VRF ID.")]


class Service(TypedDict, total=False):
    """Redirect action metadata for a service."""

    firewall_mode: str
    service_selector: int
    service_ip: str
    number_of_rlocs: int


class ShowPlatformSoftwareSteeringPolicyServiceAllResult(TypedDict):
    """Redirect services by service VRF and ID."""

    vrfs: dict[ServiceVrf, dict[ServiceId, Service]]


def service_fields(mode: str, selector: str, address: str, count: str) -> Service:
    """Read the metadata common to service listings and individual services."""
    entry = Service()
    if has_value(mode):
        entry["firewall_mode"] = mode
    if has_value(selector):
        entry["service_selector"] = int(selector)
    if has_value(address):
        entry["service_ip"] = address
    if has_value(count):
        entry["number_of_rlocs"] = int(count)
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager switch "
    r"(?P<switch>[^\s|]+) F0 service-all",
    doc_template="show platform software steering-policy forwarding-manager switch "
    "<switch> F0 service-all",
)
@register(
    OS.CISCO_IOSXE,
    "show platform software steering-policy forwarding-manager F0 service-all",
)
class ShowPlatformSoftwareSteeringPolicyServiceAllParser(
    BaseParser[
        ShowPlatformSoftwareSteeringPolicyServiceAllResult,
        "ShowPlatformSoftwareSteeringPolicyServiceAllResultWithNulls",
    ]
):
    """Parse steering service metadata."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSteeringPolicyServiceAllResult:
        """Read steering service metadata."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Forwarding Manager policy-defn Redirect action metadata")
        heading = read_heading(
            lines.rows,
            "Service ID Service VRF Firewall mode Service Selector "
            "Service IP No. Of RLOCs",
        )
        result = ShowPlatformSoftwareSteeringPolicyServiceAllResult(vrfs={})
        starts = [0, *(m.end() for m in re.finditer(r"\s{2,}", heading))]
        pattern = re.compile(
            rf"(\d+)\s+(\d+)\s+({CELL})\s+({COUNT})"
            rf"\s+({IPV4_ADDRESS}|{PLACEHOLDER})\s+({COUNT})"
        )
        for line in lines.rows:
            row = match_columns(pattern, line, starts)
            service = service_fields(row[3], row[4], row[5], row[6])
            add(result["vrfs"].setdefault(row[2], {}), row[1], service, row[0])
        return result
